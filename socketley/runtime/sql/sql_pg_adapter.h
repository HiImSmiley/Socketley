#pragma once
// The Postgres adapter: a client's and a server's side of the protocol over shared/sql/pg_wire and pg_auth, with the
// session state a transaction pooler carries between server connections (parameters, prepared statements).
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <list>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_map>

#include "sql_adapter.h"
#include "../../shared/sql/pg_auth.h"
#include "../../shared/sql/pg_wire.h"
#include "../../shared/sql/sql_lex.h"
#include "../../shared/util/arena.h"

namespace socketley::sql
{

inline constexpr size_t pg_max_message = 256u << 20;      // the longest message assembled whole
inline constexpr size_t pg_max_prepared = 500;            // statements kept per server connection
inline constexpr size_t pg_max_client_statements = 5000;  // named statements one client may hold
inline constexpr size_t pg_max_params = 200;              // session parameters one client may carry

// Messages from the bytes a connection holds: a whole message is handed over as one view and consumed, one not
// whole yet is left for the core to hand in again with more; a DataRow or CopyData that is not whole yet is handed
// over and consumed piece by piece instead, so no row is ever held whole.
class pg_framer
{
public:
    struct sink
    {
        virtual ~sink() = default;
        // A whole message, head included; false stops the feed after it.
        virtual bool message(char type, std::string_view whole) = 0;
        // A piece of a streamed message, the head in the first; `last` with its end.
        virtual bool piece(char type, std::string_view bytes, bool first, bool last) = 0;
    };
    // The bytes of `in` consumed; `bad` for a broken head or a message over pg_max_message that cannot be streamed.
    size_t feed(std::string_view in, sink& s, bool& bad);
    bool idle() const { return m_stream_left == 0; }
    void clear();

private:
    size_t m_stream_left{0};
    char m_stream_type{0};
};

class pg_server_session;
class pg_adapter;

// One client connection.
class pg_client_session final : public client_session, private pg_framer::sink
{
public:
    pg_client_session(pg_adapter& a, client_core& core);
    ~pg_client_session() override;

    size_t client_bytes(std::string_view bytes) override;
    void accepted(std::string_view cancel_key) override;
    void bound(server_session& server) override;
    void unbound() override;
    void fail(failure f, std::string_view detail, bool fatal) override;
    tx_state state() const override { return m_tx; }
    void answer_rows(const std::string_view* names, size_t columns, const std::string_view* cells, size_t rows,
                     std::string_view tag) override;

    // The server session tells its client what the server said.
    void server_ready(char status);
    void group_error() { m_group_error = true; }
    void server_gone() { m_server = nullptr; }

    // Session state, for the server session's catch-up and for tests.
    const std::map<std::string, std::string>& params() const { return m_params; }

private:
    enum class phase : uint8_t { startup, tls, auth, checking, accepting, ready, closed };
    // What the lexer said of a statement, kept with a prepared one for each later execution.
    struct noted
    {
        uint64_t fingerprint{0};
        uint8_t kind{0};
        bool read_only{false}, begins_tx{false};
    };
    struct statement
    {
        std::string query, types, normalized;
        uint16_t type_count{0};
        noted info;
        statement_facts facts() const
        {
            statement_facts f;
            f.fingerprint = info.fingerprint;
            f.kind = info.kind;
            f.read_only = info.read_only;
            f.begins_tx = info.begins_tx;
            f.normalized = normalized;
            return f;
        }
    };


    bool message(char type, std::string_view whole) override;
    bool piece(char type, std::string_view bytes, bool first, bool last) override;

    size_t startup_bytes(std::string_view bytes);
    bool startup_packet(std::string_view packet);
    void begin_auth();
    void auth_message(std::string_view body);
    void auth_step(pg::auth_server::step s, std::string& out);
    void finish_sign_in(std::string_view method, std::string groups);
    void refuse(failure f, std::string_view detail);

    // A message once signed in: kept until a server is bound, or forwarded.
    bool statement_message(char type, std::string_view whole);
    void forward(char type, std::string_view whole);
    // The lexer's facts of `text`, its views valid until the next statement.
    noted facts_of(std::string_view text, statement_facts& f, statement_info& info);
    // A statement forwarded while bound, judged and told the core; false when it was refused instead.
    bool judged_forward(std::string_view text, bool drop_to_sync, noted& n, statement_info& info);
    void refuse_unbound(char type, std::string_view text);
    void refuse_bound(std::string_view text, bool drop_to_sync);
    void hold(std::string_view whole);
    void answer_locally(char type);

    void apply_sets(const statement_info& info);
    void send_error(failure f, std::string_view detail, bool fatal);

    pg_adapter& m_adapter;
    client_core& m_core;
    pg_server_session* m_server{nullptr};
    phase m_phase{phase::startup};
    tx_state m_tx{tx_state::idle};
    pg_framer m_framer;
    uint32_t m_version{pg::version_3_0};
    std::string m_user, m_database, m_application;
    bool m_replication{false};
    pg::auth_server m_auth;
    std::string m_method;
    std::shared_ptr<bool> m_alive{std::make_shared<bool>(true)};
    // Bytes kept while no server is bound, whole messages in order.
    std::string m_held;
    bool m_waiting{false};
    bool m_skip_to_sync{false};
    bool m_drop_to_sync{false};
    std::string m_normalized;
    bool m_held_tx_end{false};
    // Session parameters as SET would set them (name lower-cased, value as SQL), their values at the last idle
    // ReadyForQuery, and the startup's, which RESET returns to.
    std::map<std::string, std::string> m_params, m_snapshot, m_startup_params;
    bool m_group_error{false}, m_group_rollback{false};
    std::unordered_map<std::string, statement> m_statements;
    bool m_direct_tls{false};
    // The first kept statement was told the core by want_server.
    bool m_noted_held{false};
    std::string m_tables;
    std::string m_out;
};

// One server connection.
class pg_server_session final : public server_session, private pg_framer::sink
{
public:
    pg_server_session(pg_adapter& a, server_core& core);
    ~pg_server_session() override;

    void start(std::string_view user, std::string_view database, std::string_view password,
               std::string_view variant) override;
    size_t server_bytes(std::string_view bytes) override;
    void reset() override;
    void abort_tx() override;
    std::string cancel_request(std::string_view key) const override;
    bool cancel_is_query() const override { return false; }
    void query(std::string_view sql, const query_param* params, size_t n, query_sink& sink) override;

    // What the client session asks of the server session while bound.
    void attach(pg_client_session* c) { m_client = c; }
    void detach() { m_client = nullptr; }
    enum class what : uint8_t { parse, bind, describe_s, describe_p, execute, close, sync, query, function, flush };
    enum class purpose : uint8_t { client, catch_up, prepend, evict, discard, rollback, sync_after_abort, core };
    // An answer the client's message (or the pooler's own) is owed; `synth` for one made here when its turn comes.
    // `rewrite` replaces the text of the error the answer is with the pooler's own (a refused statement's).
    void expect(what w, purpose p, std::string name = {}, bool synth = false, std::string rewrite = {});
    // The server's name for a statement of `query` and `types` with `hash`, and whether the server holds it.
    std::string name_for(uint64_t hash, std::string_view query, std::string_view types, bool& present);
    // The statement to close first, when keeping one more would pass pg_max_prepared; empty otherwise.
    std::string add_prepared(const std::string& name, std::string_view query, std::string_view types);
    void forget_prepared(const std::string& name);
    std::map<std::string, std::string>& params() { return m_set; }
    bool idle_queue() const { return m_expect.empty(); }
    server_core& core() { return m_core; }

private:
    enum class phase : uint8_t { none, ssl, auth, params, idle, failed };
    struct expected
    {
        what w;
        purpose p;
        bool synth{false};
        uint8_t stage{0};
        std::string name;
        std::string rewrite;
    };
    struct prepared
    {
        std::list<std::string>::iterator at;
        std::string query, types;
    };

    bool message(char type, std::string_view whole) override;
    bool piece(char type, std::string_view bytes, bool first, bool last) override;
    void send_startup();
    bool auth_message(char type, std::string_view body);
    bool answer(char type, std::string_view whole);
    void pass(std::string_view bytes, bool swallowed);
    void pop();
    void drain_synth();
    void after_error();
    void fail(failure f, std::string_view why);
    void sink_message(char type, std::string_view body);
    void sink_done();

    pg_adapter& m_adapter;
    server_core& m_core;
    // The core's own query running now, and what it has heard of its end.
    query_sink* m_sink{nullptr};
    bool m_sink_ok{true};
    std::string m_sink_tag, m_sink_code, m_sink_message, m_row;
    uint64_t m_sink_rows{0};
    bool m_streaming_core{false};
    pg_client_session* m_client{nullptr};
    phase m_phase{phase::none};
    pg_framer m_framer;
    std::string m_user, m_database, m_password;
    std::unique_ptr<pg::scram_client> m_scram;
    bool m_scram_final{false};
    std::string m_key, m_param_bytes;
    std::deque<expected> m_expect;
    bool m_copy{false};
    // The session parameters this connection holds as clients set them, and its prepared statements, newest first.
    std::map<std::string, std::string> m_set;
    std::list<std::string> m_lru;
    std::unordered_map<std::string, prepared> m_prepared;
    bool m_streaming_pass{false};
};

class pg_adapter final : public adapter
{
public:
    pg_adapter();
    const char* name() const override { return "postgres"; }
    uint16_t default_port() const override { return 5432; }
    std::unique_ptr<client_session> open_client(client_core& core) override;
    std::unique_ptr<server_session> open_server(server_core& core) override;
    std::string_view role_query() const override { return "SELECT pg_is_in_recovery()"; }
    bool is_primary(std::string_view first_column) const override { return first_column == "f"; }
    std::string unix_name(uint16_t port) const override;
    void value_json(uint32_t type, std::string_view text, std::string& out) const override;
    std::string_view type_name(uint32_t type) const override;
    std::string_view notify_sql() const override { return "SELECT pg_notify($1, $2)"; }
    bool is_console(std::string_view database) const override;

    // Messages the sessions build for one call; let go when the outermost call returns.
    socketley::arena& scratch() { return m_scratch; }
    // The ParameterStatus messages the last server sent at its sign-in, for a client signing in before it is bound.
    void remember_parameters(std::string_view bytes) { m_server_params.assign(bytes); }
    std::string_view server_parameters() const { return m_server_params; }
    // The hash a prepared statement's server name is made of; tests force collisions with the override.
    uint64_t statement_hash(std::string_view query, std::string_view types) const;
    std::function<uint64_t(std::string_view, std::string_view)> m_hash_override;
    // The process's secret an unknown user's stand-in SCRAM credential is made from.
    std::string_view stand_in_secret() const { return m_stand_in; }
    struct call
    {
        pg_adapter& a;
        explicit call(pg_adapter& ad) : a(ad) { ++a.m_depth; }
        ~call()
        {
            if (--a.m_depth == 0)
                a.m_scratch.reset();
        }
    };

private:
    socketley::arena m_scratch{4096};
    std::string m_stand_in;
    // The names type_name() handed out, kept so the views it returns stay valid.
    mutable std::unordered_map<uint32_t, std::string> m_type_names;
    std::string m_server_params;
    int m_depth{0};
};

}   // namespace socketley::sql
