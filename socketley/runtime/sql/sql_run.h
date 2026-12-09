#pragma once
// What a sql runtime runs on its worker: the shell around the database (plan sqldb_P61 8.13).  Its clients are a
// conn_server's (accept, TLS, reads into one input, writes, idle, drain); shared/sql/pg_server speaks the protocol;
// the accounts, the rules, the Lua hooks, the statistics, the verbs and socketley.sql's calls are here.
#include <algorithm>
#include <chrono>
#include <deque>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <vector>

#include "db_archive.h"
#include "db_engine.h"
#include "sql_lua.h"
#include "sql_lua_fn.h"
#include "sql_rules.h"
#include "sql_session.h"
#include "sql_stmt_stats.h"
#include "../../shared/crypto/password_file.h"
#include "../../shared/http/session_verifier.h"
#include "../../shared/crypto/service_keys.h"
#include "../../shared/crypto/tls_context.h"
#include "../../shared/http/conn_server.h"
#include "../../shared/http/notifier.h"
#include "../../shared/loop/event_loop.h"
#include "../../shared/loop/event_loop_definitions.h"
#include "../../shared/loop/file_io.h"
#include "../../shared/loop/hash_pool.h"
#include "../../shared/net/conn_handover.h"
#include "../../shared/net/failure_bar.h"
#include "../../shared/persist/watched_file.h"
#include "../../shared/sql/my_server.h"
#include "../../shared/sql/pg_server.h"

class sql_instance;
namespace socketley::ipc { class channel_transport; }

namespace socketley::sql
{

class sql_run;
class sql_nodes;
struct core_call;
class changes_front;

// An error as a refusal sends it: its sqlstate and message alone.
pg::sql_error refusal(std::string_view sqlstate, std::string message);

// A client connection: conn_server's, with the protocol's session and what the runtime knows of it.
struct client_link final : socketley::http::server_conn, pg::server_io, my::server_io
{
    explicit client_link(sql_run& r) : run(r) {}
    sql_run& run;
    std::unique_ptr<pg::server_session> s;
    std::unique_ptr<my::server_session> my;   // in place of s under --protocol mysql
    sql_session* exec{nullptr};   // the session's executor when it is the database's, not the console's
    std::unique_ptr<pg::executor> opening;   // signed in, its database's catalog still being read
    bool flush_queued{false};
    bool urgent{false};           // a notice, notification or error is queued, which Postgres flushes at once
    bool ending{false};           // closes once what is queued is sent
    bool tls_asked{false};        // start_tls() was asked inside feed(), begun once its bytes are consumed
    std::string tls_plain;
    bool local{false};
    bool studio_hop{false};       // the studio's connection for a browser, taken as not local (take_studio_hop)
    std::string net;              // the address_key of the peer, for the sign-in bar
    std::string addr;             // the peer's address as text, "local" for the unix socket
    bool signed_in_ok{false};
    std::string user, database;
    uint32_t number{0};           // the connection's number, the shard in its top byte
    std::string key_secret;       // the cancel key's secret, 32 bytes, of which a 3.0 client gets the first four
    mutable std::string binding;  // tls-server-end-point of the runtime's certificate, once the handshake is done
    clock::time_point since{};
    // Shards (plan 8.1): the shard owning the database the startup packet named, when another; a TLS connection
    // handed there goes through a socket pair this shard pumps, and one that came so carries the TLS it was had with.
    int hand_to{-1};
    std::weak_ptr<socketley::http::server_conn> pump;
    bool relaying{false};
    bool relayed_tls{false};
    bool hand_waits{false};   // handed once what this shard sends it has gone
    std::string relayed_user, relayed_alpn;
    // Reading on every shard (plan 13.x): a session on a mirror of another shard's database holds its answers until
    // its pipeline ends, so a pipeline that must write can run again on the owner, which this connection then moves
    // to with the session's state; on the owner a moved one answers nothing until that state is replayed.
    bool mirror_pending{false}, on_mirror{false};
    bool mirror_waited{false};   // waited once for this shard's mirror before going to the owner
    uint8_t hand_tries{0};       // handovers the owner's mailbox did not take yet
    std::string hand_db;         // the database hand_over() named
    bool balanced{false};        // handed at its accept to the shard holding the fewest sessions, never again
    bool placed{false};          // counted among its shard's sessions that were not moved in
    std::optional<pg::sql_error> shed;   // what a connection the runtime's limits turned away is told
    std::string held;
    bool held_lost{false};   // answers of this pipeline went out: it cannot run again elsewhere
    bool moving{false}, move_begun{false};
    // A move whose state is past what a handover carries: the state goes to the owner first, then the descriptor.
    bool parking{false}, parked{false};
    std::string move_state;  // what goes ahead of the client's bytes to the owner
    std::string my_moved;    // a MySQL session's own state, in place of a startup packet
    std::optional<carried_snapshot> carried;   // the snapshot the pipeline began with, kept for a move
    db::root adopt_at{};                       // moved in: the snapshot its block read where it came from
    uint64_t adopt_version{0}, adopt_gen{0};
    bool muted{false}, resumed{false};
    std::string sign_in_method;
    std::vector<pg::sql_error> warnings;   // what sign_in_warnings hands the session once
    std::vector<pg::sql_error> sign_in_warnings() override { return std::exchange(warnings, {}); }
    // Signed in by an idp's token: the account, when it was given, its session, and its groups as last read.
    bool idp{false}, idp_admin{false};
    std::string idp_sub, idp_sid;
    int64_t idp_ms{0};
    std::vector<std::string> idp_groups;
    size_t silent_left{0};
    char tx_at_start{'I'};   // the transaction status the pipeline began in
    static constexpr size_t held_max = 256u << 10;
    // A statement still running, or input still to be fed after one, answers in one write, as Postgres flushes at
    // ReadyForQuery, unless this much is queued.
    static constexpr size_t running_hold_max = 64u << 10;
    bool holds_output() const
    {
        return s && !urgent && out.size() < running_hold_max && (s->busy() || (waiting && in.size() != 0));
    }

    // pg::server_io
    void send(std::string_view bytes) override;
    bool start_tls(std::string_view plain_answer) override;
    bool tls_available() const override;
    bool is_tls() const override { return (ssl && handshaken) || relayed_tls; }
    bool is_local() const override { return local; }
    std::string_view alpn() const override;
    std::string certificate_user() const override;
    std::string_view channel_binding() const override;
    pg::account account_of(std::string_view user) override;
    void take_studio_hop();
    // This machine's own connection, with what that grants; the studio's are not, though their channel is private.
    bool trusted_local() const { return local && !studio_hop; }
    void check_password(std::string_view user, std::string_view password, std::function<void(bool ok)> done) override;
    void check_token(std::string_view user, std::string_view token, std::function<void(bool ok)> done) override;
    std::string oauth_error() override;
    // An idp token of the account `user` names: its standing kept on the link; false for none.
    bool took_token(std::string_view user, std::string_view token);
    bool may_sign_in() override;
    void sign_in_failed(std::string_view user, std::string_view method) override;
    void open(std::string_view user, std::string_view database, std::string_view method,
              std::function<void(std::unique_ptr<pg::executor>, pg::sql_error)> done) override;
    void opened(std::unique_ptr<pg::executor> e, pg::sql_error why,
                std::function<void(std::unique_ptr<pg::executor>, pg::sql_error)> done);
    uint32_t process_id() const override { return number; }
    std::string_view secret() const override { return key_secret; }
    void cancel(uint32_t pid, std::string_view secret) override;
    bool hand_over(std::string_view database) override;
    const pg::sql_error* turned_away() const override { return shed ? &*shed : nullptr; }
    bool redirect(pg::sql_error& e) override;
    void pipeline_done() override;
    void pipeline_flushed() override;
    void wake() override;
    void close() override;

    // my::server_io, where it differs from pg::server_io.
    bool start_tls() override { return start_tls(std::string_view()); }
    const std::string* sha2_cached(std::string_view user) override;
    void sha2_cache(std::string_view user, std::string verifier) override;
    const my::auth::rsa_key* rsa() override;
    void open(std::string_view user, std::string_view database,
              std::function<void(std::unique_ptr<my::executor>, pg::sql_error)> done) override;
    uint32_t connection_id() const override { return number; }
    void kill(uint32_t id, bool query_only, std::function<void(bool found)> done) override;
    void command_done() override { pipeline_done(); }

    // Whichever protocol's session the connection has.
    bool session_busy() const { return s ? s->busy() : my && my->busy(); }
    bool session_signed_in() const { return s ? s->signed_in() : my && my->signed_in(); }
    void terminate(const pg::sql_error& why)
    {
        if (s)
            s->terminate(why);
        else if (my)
            my->terminate(why);
    }
    void cancel_statement()
    {
        if (s)
            s->cancel();
        else if (my)
            my->cancel();
    }

    // The executor for a session signed in as `user` to `database`: the console's or the database's.
    std::unique_ptr<pg::executor> executor_for(std::string_view user, std::string_view database,
                                               pg::sql_error& refusal);
};

class sql_run : public io_handler, public db::cluster_host
{
public:
    sql_run(sql_instance& owner, event_loop& loop);
    ~sql_run() override;
    sql_run(const sql_run&) = delete;
    sql_run& operator=(const sql_run&) = delete;

    bool start(std::string& why);
    void on_loop_turn();
    void on_cqe(struct io_uring_cqe* cqe) override;
    bool drained() const;
    // No new work from here; the ring's completions still owed are taken until drained().
    void stop();
    // Whether --audit records a statement that ran (`refused` false) or one the rules refused.
    bool audits(bool refused) const;
    // A statement as an audit record to every name of --notify-targets: who, when, its fingerprint and normalized
    // text, its result (ok or the SQLSTATE) and rows.
    void audit(const session_who& w, uint64_t fingerprint, std::string_view statement, std::string_view result,
               uint64_t rows, uint64_t took_us);

    size_t conn_count() const { return m_clients.size(); }
    std::string stats() const;
    // The CLI's verbs: whether `v` is one, the header of its table, and this shard's rows (or "error: ..." text).
    static bool is_verb(std::string_view v);
    static std::string verb_header(std::string_view v);
    std::string verb(const std::vector<std::string>& words);
    // A call of socketley.sql or a sibling shard's word; false for a payload that is neither.
    bool serve_deferred(uint64_t ticket, std::string_view target, std::string_view payload);

    // What sessions share: the rules, the hooks, the statistics, the owner.
    const rules& current_rules() const { return m_rules.value(); }
    sql_lua& lua() { return m_lua; }
    stmt_stats& statements() { return m_stmts; }
    sql_instance& owner() { return m_owner; }
    sql_nodes* nodes() const { return m_nodes.get(); }
    // --nodes: database `key`'s files replaced by its leader's checkpoint, copied to `dir`/copy.data with `control`:
    // its sessions ended, its engine let go, the files swapped once nothing holds it, and opened again.
    void install_copy(uint64_t key, const std::string& dir, std::string control, uint64_t cookie);
    // The ring's file operations, for a sync the loop must not wait on.
    file_io& fio() { return m_fio; }
    const user_table& users() const { return m_users; }
    // Counts each read of --users, so a holder of signed-in connections (the studio's) knows to sign in again.
    uint64_t users_generation() const { return m_users_gen; }
    // The engine of database `name` for a session, which keeps it open; null with `refusal` (3D000 for one that does
    // not exist, 55000 for one that takes no connections, 53300 past its limit, which a superuser may pass).
    std::shared_ptr<db::db_engine> engine_of(std::string_view name, bool superuser, pg::sql_error& refusal);
    // db::cluster_host: socketley_global's view, CREATE and DROP DATABASE.
    std::shared_ptr<const db::catalog_view> global_view() const override;
    void create_database(db::database_desc d, const std::string& from, uint32_t pid,
                         std::function<void(db::db_error)> done) override;
    void drop_database(const std::string& name, bool force, uint32_t pid,
                       std::function<void(db::db_error)> done) override;
    void write_global(std::vector<db::catalog_change> changes, std::function<void(db::db_error)> done) override;
    void refs_changed(const std::string& database, std::function<void()> done) override;
    // pg_stat_activity and pg_cancel/terminate_backend: this shard's sessions, which are all of its databases'.
    std::vector<db::backend_activity> backends() const override;
    std::vector<db::database_activity> database_stats() const override;
    std::vector<db::system_row> lock_rows() const override;
    int signal_backend(uint32_t pid, bool terminate, const std::string& user, bool superuser) override;
    // A split's ranges on the shards that mirror the database, neither this one nor its owner.
    uint32_t split_shards(const std::string& database) const override;
    uint64_t split_range(const db::fragment_ask& ask, uint32_t nth, std::function<void(bool, std::string)> done) override;
    void split_cancel(uint64_t id) override;
    // Partitions over the shards (plan P3, sql_parts.cpp).
    uint32_t part_slots() const override { return m_nshards; }
    uint32_t home_slot(const std::string& database) const override;
    void part_run(const std::string& database, uint32_t slot, uint64_t key, const std::string& user, std::string sql,
                  std::string copy, bool fresh, std::function<void(db::db_error, db::routine_answer)> done) override;
    void part_end(uint64_t key) override;
    // With --nodes the node's number too, since another node's sessions may reach the same participant.
    uint64_t part_key() override;
    uint64_t part_boot() override;
    void part_hold_leader(const std::string& database,
                          std::function<void(db::db_error, std::function<void()>)> held) override;
    struct counters
    {
        uint64_t accepted{0}, signed_in{0}, auth_failures{0}, transactions{0}, queries{0}, query_timeouts{0};
        uint64_t cancels{0}, kills{0}, slow{0}, violations{0}, rule_refusals{0}, calls{0};
        uint64_t handed_out{0}, handed_in{0}, handed_tls{0}, relayed{0}, balanced_out{0}, balanced_in{0};
        uint64_t mirror_sessions{0}, moved_out{0}, moved_in{0}, move_refused{0};
        uint64_t cdc_calls{0};
        uint64_t graph_views{0}, graph_asks{0};   // a mirror's hnsw searches on its view, and those the owner ran
    };
    counters& counts() { return m_c; }
    event_loop& loop() { return m_loop; }
    size_t client_count() const { return m_clients.size(); }
    // KILL [QUERY] `id` from `user`'s session: false where there is no such connection or it is not theirs to end.
    bool kill_client(uint32_t id, std::string_view user, bool query_only);
    // The same on whichever shard has the connection: `done(found)`, on a later turn when another shard is asked.
    void kill_anywhere(uint32_t id, std::string_view user, bool query_only, std::function<void(bool found)> done);
    // A full caching_sha2_password sign-in's verifier, given to every other shard, whose connections then sign in fast.
    void share_sha2(std::string_view user, std::string_view form, std::string_view verifier);
    // Whether connection `id` has sent most of what it was given: a walsender sends more only then.
    bool client_room(uint32_t id) const;

    // ── the change feed (sql_changes.h) ──
    const std::vector<socketley::service_key>& feed_keys() const { return m_keys.value(); }
    // Whether `db` is a database of the runtime, which a stream may follow; false with `why`.
    bool feed_known(const std::string& db, std::string& why) const;
    // A listener of the feed of `db` when this shard owns it, else 0.
    uint64_t listen_feed(const std::string& db, std::function<void()> f);
    void unlisten_feed(const std::string& db, uint64_t id);
    // A page of `db`'s feed, from its engine here or by the cdc call of the shard that owns it.
    void fetch_page(const std::string& db, db::feed_query q, std::function<void(db::feed_page)> done);

    // A mirror's hnsw read: the `ef` nearest table keys from the owner of `db`, `out->exact` where it has no graph.
    void search_at_owner(const std::string& db, db::tree_id table, db::tree_id tree, db::vec::opclass c,
                         const std::vector<std::string>& options, std::string_view q, size_t ef, uint64_t oldest,
                         std::shared_ptr<db::vec::remote_graphs::found> out, std::function<void()> done);
private:
    friend struct client_link;
    friend class changes_front;
    friend class studio;
    friend struct core_call;
    friend class console_session;

    struct front_hooks final : socketley::http::conn_hooks
    {
        explicit front_hooks(sql_run& r) : run(r) {}
        sql_run& run;
        std::shared_ptr<socketley::http::server_conn> make_conn() override;
        void accepted(const std::shared_ptr<socketley::http::server_conn>& c) override;
        bool answers_refusal() const override { return true; }
        void serve(const std::shared_ptr<socketley::http::server_conn>& c) override;
        bool keeps_open(const socketley::http::server_conn& c) const override;
        bool holds_output(const socketley::http::server_conn& c) const override
        {
            return static_cast<const client_link&>(c).holds_output();
        }
        bool closes_idle(const socketley::http::server_conn& c) const override;
        void closing(const std::shared_ptr<socketley::http::server_conn>& c) override;
        bool exchange_of(const socketley::http::server_conn& c, bool& half_closed, bool& answer_owed) const override;
        bool written(const std::shared_ptr<socketley::http::server_conn>& c) override;
        void reads_stopped(const std::shared_ptr<socketley::http::server_conn>& c) override;
    };
    // The shard's end of a TLS connection's socket pair to the database's shard: what comes back goes to the client.
    struct pump_hooks final : socketley::http::conn_hooks
    {
        explicit pump_hooks(sql_run& r) : run(r) {}
        sql_run& run;
        std::shared_ptr<socketley::http::server_conn> make_conn() override;
        void accepted(const std::shared_ptr<socketley::http::server_conn>& c) override;
        void serve(const std::shared_ptr<socketley::http::server_conn>& c) override;
        bool written(const std::shared_ptr<socketley::http::server_conn>& c) override;
        bool keeps_open(const socketley::http::server_conn&) const override { return true; }
        bool closes_idle(const socketley::http::server_conn&) const override { return false; }
        void closing(const std::shared_ptr<socketley::http::server_conn>& c) override;
    };

    bool listen_unix(uint16_t port, std::string& why);
    void end_client(client_link& c);
    void close_client(client_link& c);
    void flush_later(client_link& c);
    std::shared_ptr<client_link> shared_of(client_link& c);
    void tick();
    void arm_tick();
    void refresh_files();
    void refresh_users();
    bool load_users(std::string& why);
    void next_call_step(core_call& c);
    void start_call(core_call& c);   // a call's first step, once its database has read its catalog
    void arm_later();                // the no-op of m_later_req, once, unless stopped
    // `f` after `ms` on the ring, unless the runtime stops first.
    void after(uint64_t ms, std::function<void()> f);
    // A moved session's snapshot, pinned here for the owner's taking it over: held carried_hold_ms.
    void keep_carried(carried_snapshot c);
    static constexpr uint64_t carried_hold_ms = 10000;
    std::map<uint64_t, carried_snapshot> m_carried;
    uint64_t m_carried_next{0};

    // ── shards (plan 8.1) ──
    // The shard serving database `d`; this one with a single shard.
    uint32_t owner_of(const db::database_desc& d) const;
    bool sharded() const { return m_nshards > 1; }
    // The mailbox and the shard calls; nothing with a single shard.
    bool start_shards(std::string& why);
    void stop_shards();
    // A relayed client's bytes into its pair.
    void relay(client_link& c);
    // A request of the shard calls to shard `to`, its answer an error or none.
    void ask_shard(uint32_t to, std::string payload, std::function<void(db::db_error)> done);
    static std::string encode_create(const db::database_desc& d, const std::string& from, uint32_t pid);
    static std::string encode_copy(const db::database_desc& d, const std::string& from, uint32_t pid);
    static std::string encode_write(const std::vector<db::catalog_change>& changes);
    static std::string encode_drop(const std::string& name, bool force, uint32_t pid);
    // Shard 0: `changes` written to socketley_global, the databases this shard owns opened, and every other shard
    // given the new rows before `done`.
    void commit_global(std::vector<db::catalog_change> changes, std::function<void(db::db_error)> done);
    void send_rows(std::function<void()> done);
    // --nodes, shard 0: socketley_global's leader told to the other shards, whose databases' leaderships follow it.
    void send_node_leader(uint32_t number);
    uint32_t m_told_leader{UINT32_MAX};
    uint32_t m_told_ticks{0};
    // Another shard: socketley_global's rows as shard 0 sent them, taken when newer than the copy held.
    bool take_rows(std::string_view encoded);
    void ask_rows();
    // The databases this shard owns opened, those not yet; clients taken once the first copy is here.
    void open_owned();
    void shard_call(uint64_t ticket, std::string_view payload);
    void answer_ticket(uint64_t ticket, std::string reply);
    // `here_only`: a session moved off the shard in its top byte, looked for on this one alone.
    void cancel_here(uint32_t pid, std::string_view secret, bool here_only = false);
    // The connection whose startup packet named another shard's database given to it: false when it could not be.
    bool hand(const std::shared_ptr<client_link>& c);
    void take_handed(int fd, std::string backlog);
    // Each shard's sessions not moved in, in the words every shard writes: the reuseport hash spreads accepts unevenly.
    void placed_add(uint32_t shard, int64_t n);
    int64_t placed_at(uint32_t shard) const;
    // A connection just accepted handed before a byte is read to the shard holding the fewest, when that is two fewer.
    bool balance(const std::shared_ptr<client_link>& c);
    // ── reading on every shard (plan 13.x) ──
    // A mirror of another shard's database `name` asked for once; its shared pages come through the mailbox.
    void ask_mirror(const db::database_desc& d);
    // Whether a mirror of `name` was asked for here and is not ready yet.
    bool mirror_coming(std::string_view name) const;
    // `c` waits for that mirror, at most mirror_wait_ms; then its startup is read again, here or handed to the owner.
    void wait_mirror(const std::string& name, const std::shared_ptr<client_link>& c);
    void mirror_settled(const std::string& name);
    void hand_later(const std::shared_ptr<client_link>& c);
    // A connection whose handover waited: its session begun again, which asks for the handover anew.
    void start_again(const std::shared_ptr<client_link>& c);
    // --protocol mysql: the session of `l`, greeted here or, before that, handed to its database's owner; `moved` is
    // the state of one moved from another shard.
    void start_mysql(const std::shared_ptr<client_link>& l, const std::string* moved = nullptr);
    static constexpr uint64_t mirror_wait_ms = 500;
    void open_mirror(int fd, std::string_view rest);
    // The shard whose pages mirror `e` of `name` ended: a restart of it publishes to new pages, never to these.
    void mirror_owner_ended(const std::string& name, const std::shared_ptr<db::db_engine>& e);
    // The owner: database `name`'s shared pages given to shard `to`, once its engine is ready.
    void give_pages(const std::string& name, uint32_t to, uint64_t ticket);
    // A mirror session's connection to the owner with its state, once what it answered before is out.
    void move(const std::shared_ptr<client_link>& c);
    bool wait_for_room(const std::shared_ptr<client_link>& c, int room);
    void move_failed(client_link& c);
    // Mirrors of `name` closed on the other shards, their sessions ended with `force`; `done(sessions left)`.
    void unmirror_peers(const std::string& name, bool force, std::function<void(size_t)> done);
    void send_warm();
    // The same through the owner's helper threads, where this shard has no view of its graph or a search here tore.
    void search_remote(const std::string& db, db::tree_id table, db::tree_id tree, db::vec::opclass c,
                       const std::vector<std::string>& options, std::string_view q, size_t ef, uint64_t oldest,
                       std::shared_ptr<db::vec::remote_graphs::found> out, std::function<void()> done);
    // A mirror: the owner asked for the graph's memfd (at most once a second an index), which open_graph() maps.
    void ask_graph(const std::string& db, db::tree_id table, db::tree_id tree, db::vec::opclass c,
                   const std::vector<std::string>& options);
    void open_graph(int fd, std::string_view rest);
    // The owner: the graph's memfd given to shard `to` once it is ready.
    void give_graph(const std::string& db, db::tree_id table, db::tree_id tree, db::vec::opclass c,
                    const std::vector<std::string>& options, uint32_t to);
    // The owner: that search on its graph, answered to `ticket` (empty: no graph to search).
    void search_graph(uint64_t ticket, const std::string& db, db::tree_id table, db::tree_id tree, db::vec::opclass c,
                      const std::vector<std::string>& options, std::string q, size_t ef, uint64_t oldest);
    std::string box_path(uint32_t shard) const;
    // An engine on the runtime's ring and timers, opened and recovered.
    bool open_engine(db::db_engine& e, const db::engine_options& o, std::string& why);
    // Database `d`'s engine at <dir>/db/<oid>, made on first open; its files go when it is dropped and let go.
    std::shared_ptr<db::db_engine> open_database(const db::database_desc& d, std::string& why);
    // Database `id`'s role counts written to socketley_global when its catalog makes them other than recorded there,
    // `done` once they are as the catalog was at the call or later.
    void count_refs(uint32_t id, std::function<void()> done = {});
    // socketley_global's catalog is read: the first start's databases written, every database opened, clients taken.
    void databases_ready();
    template <class F>
    void each_engine(F f) const
    {
        if (m_global)
            f(*m_global);
        for (auto& [name, e] : m_dbs)
            f(*e);
        for (auto& [name, e] : m_mirrors)
            f(*e);
    }
    // The live sessions on database `name` other than `pid`'s, and whether `pid`'s is still there to be answered.
    std::vector<client_link*> sessions_on(std::string_view name, uint32_t pid, bool& asker) const;
    // 55006 with Postgres' DETAIL for `n` other sessions.
    static db::db_error in_use(std::string message, size_t n);
    // CREATE DATABASE ... TEMPLATE `from` once nobody else uses it, which waits for them as Postgres does.
    // `finish`: the row written here after; without it the copy alone, for shard 0 to write the row.
    void copy_attempt(db::database_desc d, const std::string& from, uint32_t pid, int tries, bool finish,
                      std::function<void(db::db_error)> done);
    // The new database's row written, its engine opened; `made` is a copied directory to remove on failure.
    void finish_create(db::database_desc d, bool made, std::function<void(db::db_error)> done);
    // One look at who else uses the database DROP DATABASE is to remove, which waits for them as Postgres does.
    void drop_attempt(const std::string& name, bool force, uint32_t pid, int tries,
                      std::function<void(db::db_error)> done);
    void drop_counted(const std::string& name, bool force, uint32_t pid, int tries, size_t remote,
                      std::function<void(db::db_error)> done);
    // `answer` to a peer's CREATE or DROP DATABASE, while which `pid` counts as an asker that is still there.
    std::function<void(db::db_error)> peer_asks(uint32_t pid, std::function<void(db::db_error)> answer);
    void answer_call(core_call& c, std::string reply);
    // The cdc call of stream's and search's sql:// sources, on the db call's marker.
    void cdc_call(uint64_t ticket, std::string_view payload);
    // --web's /_changes and --keys, read again when the file changes.
    std::unique_ptr<changes_front> m_web;
    watched<std::vector<socketley::service_key>> m_keys;
    std::string m_keys_error;
    void refresh_keys(std::string* why);

    sql_instance& m_owner;
    event_loop& m_loop;
    file_io m_fio;
    hash_pool m_hash{1};
    // hnsw searches, so many sessions' nearest-neighbour reads use the machine's cores and not the loop's one.
    hash_pool m_search{std::max(2u, std::thread::hardware_concurrency()) - 1};
    front_hooks m_front_hooks{*this};
    socketley::http::conn_server m_front;
    pump_hooks m_pump_hooks{*this};
    std::unique_ptr<socketley::http::conn_server> m_pumps;
    client_link* m_binding{nullptr};         // the client a pump adopted now belongs to
    struct handed_meta
    {
        sockaddr_storage peer{};
        bool tls{false};
        std::string user, binding, alpn;
        // A session moved from a mirror: who signed in how, its number and key, its startup packet, and how many of
        // the bytes that follow replay its state without answering.
        bool resumed{false};
        std::string as_user, method, key, startup;
        uint32_t number{0};
        uint64_t silent{0};
        db::root at{};             // the snapshot its transaction block read on the mirror (version 0: none)
        uint64_t version{0}, gen{0};
        // Handed at its accept for the shards' balance, counted on this shard by the one that gave it; seen by accepted().
        bool balanced{false}, taken{false};
    };
    // --archive: the databases this shard writes, their logs and bases uploaded; a restore asked for, its errors.
    std::unique_ptr<db::archive> m_archive;
    // --notify-targets: where --audit's records go, each to every name the file gives.
    std::unique_ptr<socketley::notifier> m_notify;
    std::vector<std::string> m_notify_names;
    // --nodes: this shard's links and the Raft groups of the databases it owns.
    std::unique_ptr<sql_nodes> m_nodes;
    // On a node of a cluster: the engines whose rows the catalog no longer holds closed, their groups with them.
    void close_gone(const db::catalog_view& v);
    // The key of an engine's Raft group: 0 for socketley_global, the database's oid.
    static uint64_t group_key(const db::database_desc& d) { return d.id; }
    std::unique_ptr<db::restore> m_restore;
    std::string m_restore_error;
    bool m_restored{false};
    // The archive's key of an engine: its directory below the runtime's ("global", "db/<oid>").
    std::string archive_key(const db::db_engine& e) const;
    void archive_tick();
    // Shard 0 at a start with <dir>/restore.request: every database fetched from the archive before any is opened.
    bool start_restore(std::string& why);
    void open_global();
    void restore_failed(std::string why);
    // Mirrors of other shards' databases by name, and those asked for.
    std::map<std::string, std::shared_ptr<db::db_engine>, std::less<>> m_mirrors;
    std::unordered_map<std::string, uint64_t> m_graph_asked;   // a mirror's last ask for a graph, by database and tree
    std::set<std::string, std::less<>> m_mirror_asked;
    // Moved sessions' states sent ahead of their descriptors, by number, each until its descriptor comes or 10 s pass.
    struct parked_state
    {
        std::string key, startup, state;
        uint64_t serial{0};
    };
    std::unordered_map<uint32_t, parked_state> m_parked;
    uint64_t m_parked_serial{0};
    // Ranges of this shard's splits out on other shards, by id: the shard each went to.
    std::map<uint64_t, uint32_t> m_split_open;
    uint64_t m_split_seq{0};
    // Ranges of other shards' splits running here, by the asking shard and its id: the mirror, kept while its session
    // reads it, and the session.
    std::map<std::pair<uint32_t, uint64_t>, std::pair<std::shared_ptr<db::db_engine>, std::shared_ptr<db::db_session>>>
        m_ranges;
    std::vector<uint32_t> far_shards(const std::string& database) const;
    // ── partitions over the shards (sql_parts.cpp) ──
    // Participant sessions this shard runs for other shards' (and its own) sessions, by their key.
    struct part_call
    {
        std::string name, user, sql, copy;
        bool fresh{false};
        std::function<void(std::string)> answer;
    };
    struct part_session
    {
        std::shared_ptr<db::db_engine> engine;
        std::shared_ptr<db::db_session> s;
        std::function<void(std::string)> running;   // the answer of the statement that runs, given once
        std::deque<part_call> queued;               // statements sent while one runs, in the order they came
        uint64_t pinned{0};                         // the group whose lead it holds here (sql_nodes::pin_lead), 0 none
        // Lets the running statement's sink go of itself and its session, and hands the sink over to be kept.
        std::function<std::shared_ptr<void>()> unhook;
    };
    std::map<uint64_t, part_session> m_part_sessions;
    uint64_t m_part_seq{0};
    std::set<uint64_t> m_part_opening;   // sessions whose BEGIN waits here for their participant database to open
    uint64_t m_part_boot{0};   // wall clock in microseconds at the first part_boot()
    // `sql` run here, in session `key`'s participant session of `name`: the answer encoded (part_answer).
    void part_here(std::string name, uint64_t key, std::string user, std::string sql, std::string copy, bool fresh,
                   int tries, std::function<void(std::string)> answer);
    void part_end_here(uint64_t key);
    // --nodes: a participant statement run where the participant database's group leads, through the node links when
    // that is another node; one that came from another node runs here or is refused, never sent on.
    void part_route(std::string name, uint64_t key, std::string user, std::string sql, std::string copy, bool fresh,
                    bool from_node, int tries, std::function<void(std::string)> answer);
    std::map<uint64_t, uint32_t> m_part_forwarded;   // session key -> the node its participant sessions run on
    // Another node's call of an op (sql_nodes::call), answered through answer_ticket by a ticket of node_ticket.
    static constexpr uint64_t node_ticket = uint64_t{1} << 63;
    void node_call(uint32_t from, uint64_t request, std::string_view payload);
    std::map<uint64_t, std::pair<uint32_t, uint64_t>> m_node_calls;   // ticket -> the calling node and its request
    uint64_t m_node_call_seq{0};
    // The leader's side of part_hold_leader: database `name`'s commits over several shards held for hold `id`.
    void part_hold_here(std::string name, uint64_t id, int tries, std::function<void(std::string)> answer);
    void part_unhold_here(uint64_t id);
    // `done(true)` once this node's copy of `database` has every commit its leader answered before the call.
    void part_fresh(const std::string& database, std::function<void(bool)> done);
    struct part_held
    {
        std::shared_ptr<db::db_engine> e;
        int64_t at_ms{0};
    };
    std::map<uint64_t, part_held> m_part_holds;
    uint64_t m_part_hold_seq{0};
    // Whether gid's commit over several shards committed in database `name` (1), did not (0), or is not known here (-1).
    void part_outcome_here(const std::string& name, const std::string& gid, std::function<void(int)> done);
    // Participants left prepared by a coordinator that went: committed or rolled back as their database decided.
    void part_resolve_tick();
    // Whether participant `name` holds `gid` prepared: 1 yes, 0 no, -1 not known (not open here).
    int part_prepared_here(const std::string& name, const std::string& gid);
    // The same asked where the participant is: its leading node with --nodes, then its owner shard.
    void part_prepared_at(const std::string& name, const std::string& gid, bool from_node, std::function<void(int)> done);
    // A database's decisions whose participants have all settled, erased at its owner once a minute.
    void part_sweep_tick(int64_t now_ms);
    void part_sweep(std::shared_ptr<db::db_engine> e, db::oid id);
    int64_t m_part_swept_ms{0};
    uint32_t m_part_sweeps{0};
    void part_settle(const std::string& name, const std::string& gid, const std::string& role, bool commit);
    std::set<std::string> m_part_resolving;
    int64_t m_part_resolved_ms{0};
    // Participant `name` of database `of` at `slot` made through shard 0, `done` once its owner has it.
    void part_make(const db::database_desc& of, uint32_t slot, std::function<void(db::db_error)> done);
    void run_range(std::shared_ptr<db::fragment_ask> a, uint32_t from, uint64_t id, uint64_t ticket);
    std::map<std::string, std::vector<std::weak_ptr<client_link>>, std::less<>> m_mirror_waiters;
    std::multiset<uint32_t> m_peer_askers;   // connection numbers of sessions whose request came from another shard
    handed_meta* m_incoming{nullptr};        // what came with a connection being adopted now
    uint32_t m_shard{0}, m_nshards{1};
    std::unique_ptr<socketley::ipc::channel_transport> m_peers;
    std::unique_ptr<socketley::net::handover_box> m_box;
    // Another shard's copy of socketley_global, as of shard 0's commit `m_rows_ts`.
    std::shared_ptr<const db::catalog_view> m_rows;
    uint64_t m_rows_ts{0};
    std::unique_ptr<tls_context> m_tls;
    bool m_stopped{false};
    std::string m_unix_path;

    uint32_t m_next_number{1};
    std::unordered_map<uint32_t, std::shared_ptr<client_link>> m_clients;   // by connection number
    // Connections whose session took up work again on a later turn, fed at the next loop turn.
    std::vector<std::weak_ptr<client_link>> m_resume;
    std::unordered_map<core_call*, std::unique_ptr<core_call>> m_calls;
    // Calls whose statement ended, stepped on by the next turn's no-op so the session that answered is left first.
    std::vector<core_call*> m_call_steps;

    user_table m_users;
    uint64_t m_users_gen{0};
    // --protocol mysql: caching_sha2_password's verifiers of full sign-ins, each beside the password form it was
    // checked against so a changed password drops it, and the key a client without TLS encrypts its password with.
    struct sha2_entry
    {
        std::string form, verifier;
    };
    std::unordered_map<std::string, sha2_entry> m_sha2;
    std::unique_ptr<my::auth::rsa_key> m_rsa;
    // --idp: the provider whose access tokens sign clients in, by OAUTHBEARER or as a --users name's password.
    std::unique_ptr<socketley::idp::session_verifier> m_idp;
    socketley::file_stamp m_users_stamp;  // what the --users file was when last read
    socketley::failure_bar m_bar;
    watched<rules> m_rules;
    std::string m_rules_error;
    clock::time_point m_next_refresh{};
    clock::time_point m_next_standing{};   // when the idp's sessions are checked against its standing next
    stmt_stats m_stmts;
    sql_lua m_lua;
#ifndef SOCKETLEY_NO_LUA
    sql_lua_fn m_lua_fns;   // LANGUAGE lua's functions for every database, kept past the engines below
#endif
    // The runtime's databases (plan 8.1/8.2): socketley_global's engine holds their rows, each has an engine.
    db::engine_options m_eo;                    // what each database's engine opens with, its directory aside
    std::unique_ptr<db::db_engine> m_global;
    std::map<std::string, std::shared_ptr<db::db_engine>, std::less<>> m_dbs;   // by name
    std::map<std::string, std::shared_ptr<bool>, std::less<>> m_dropped;        // an open database's dropped flag
    // A database whose role counts are being written to socketley_global, and who waits for them.
    struct refs_write
    {
        bool busy{false}, again{false};
        std::vector<std::function<void()>> waiters;
    };
    std::unordered_map<uint32_t, refs_write> m_refs_writes;
    // Engines their last session let go, freed on the next loop turn rather than inside one of their own callbacks.
    struct retired_db
    {
        std::unique_ptr<db::db_engine> e;
        std::string dir;
        std::shared_ptr<bool> dropped;
    };
    std::shared_ptr<std::vector<retired_db>> m_retired{std::make_shared<std::vector<retired_db>>()};
    void free_retired();
    // Links closed from inside their session's own calls (a refused sign-in, a Terminate): the session freed the same way.
    std::vector<std::shared_ptr<client_link>> m_closed;
    void free_closed();
    // --nodes: copies of a leader's checkpoint waiting for their database's engine to go, by its directory.
    struct copy_install
    {
        std::string name;
        uint64_t key{0}, cookie{0};
        std::string control;
        // Its control file on its way to the disk, the install listed until it is so nothing opens the new pages.
        bool writing{false};
    };
    std::map<std::string, copy_install> m_installs;
    void finish_install(const std::string& dir);
    bool installing(std::string_view name) const;
    std::set<std::string, std::less<>> m_making;  // names CREATE DATABASE is making
    bool m_accepting{false};
    std::vector<std::pair<uint64_t, std::string>> m_early_calls;  // calls come before the databases were open
    std::vector<std::pair<int, std::string>> m_early_handed;      // connections handed in before they were open

    io_request m_tick_req{};
    // The database's timers (pg_sleep): each a timeout on the ring with what runs when it ends.
    struct timer
    {
        io_request req{};
        __kernel_timespec ts{};
        std::function<void()> f;
    };
    std::unordered_map<io_request*, std::unique_ptr<timer>> m_timers;
    // A no-op on the ring, so the database's parked work runs on the next turn rather than at the next tick.
    io_request m_later_req{};
    bool m_later_armed{false};
    __kernel_timespec m_tick_ts{};
    bool m_tick_armed{false};
    std::shared_ptr<bool> m_alive{std::make_shared<bool>(true)};
    counters m_c;
};

}   // namespace socketley::sql
