// The MySQL and MariaDB adapter (sql-h2): its client and server sessions over shared/sql/my_wire and my_auth.
#include "sql_adapter.h"

#include <algorithm>
#include <deque>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "../../shared/sql/my_auth.h"
#include "../../shared/sql/my_types.h"
#include "../../shared/sql/my_wire.h"
#include "../../shared/sql/sql_fingerprint.h"
#include "../../shared/sql/sql_lex.h"
#include "../../shared/util/byte_codec.h"
#include "../../shared/util/transparent_string.h"

namespace socketley::sql
{

namespace
{

namespace my = socketley::sql::my;
namespace auth = socketley::sql::my::auth;

// What a client is offered: the capabilities whose packets the adapter reads and converts (zlib compression on the
// client's side alone), never LOCAL INFILE, zstd, query attributes, optional metadata or IGNORE_SPACE, which would make a pooled server connection answer
// one client differently from another; FOUND_ROWS does too, and is served by a pool of its own (sign_in::variant).
constexpr uint64_t client_offer = my::cap::long_password | my::cap::long_flag | my::cap::connect_with_db | my::cap::found_rows |
                                  my::cap::protocol_41 | my::cap::transactions | my::cap::secure_connection |
                                  my::cap::multi_statements | my::cap::multi_results | my::cap::ps_multi_results |
                                  my::cap::plugin_auth | my::cap::connect_attrs | my::cap::plugin_auth_lenenc |
                                  my::cap::session_track | my::cap::deprecate_eof | my::cap::ignore_sigpipe |
                                  my::cap::compress;

// What a server connection asks for, the same for every connection of the pool.
constexpr uint64_t server_ask = my::cap::long_password | my::cap::long_flag | my::cap::connect_with_db |
                                my::cap::protocol_41 | my::cap::transactions | my::cap::secure_connection |
                                my::cap::multi_statements | my::cap::multi_results | my::cap::ps_multi_results |
                                my::cap::plugin_auth | my::cap::connect_attrs | my::cap::plugin_auth_lenenc |
                                my::cap::session_track | my::cap::deprecate_eof;

constexpr uint32_t max_packet = 0xffffff;
// A whole packet the adapter holds to read is bounded; MySQL's own max_allowed_packet default is 64 MiB.
constexpr size_t max_held = 64u << 20;

// The collations a handshake names by number, as SET NAMES needs them by name.
struct collation
{
    uint8_t id;
    const char* charset;
    const char* name;
};
constexpr collation collations[] = {
    {8, "latin1", "latin1_swedish_ci"},      {11, "ascii", "ascii_general_ci"},
    {28, "gbk", "gbk_chinese_ci"},           {33, "utf8mb3", "utf8mb3_general_ci"},
    {45, "utf8mb4", "utf8mb4_general_ci"},   {46, "utf8mb4", "utf8mb4_bin"},
    {47, "latin1", "latin1_bin"},            {48, "latin1", "latin1_general_ci"},
    {63, "binary", "binary"},                {83, "utf8mb3", "utf8mb3_bin"},
    {192, "utf8mb3", "utf8mb3_unicode_ci"},  {224, "utf8mb4", "utf8mb4_unicode_ci"},
    {246, "utf8mb4", "utf8mb4_unicode_520_ci"}, {255, "utf8mb4", "utf8mb4_0900_ai_ci"},
};

const collation* collation_of(uint8_t id)
{
    for (const collation& c : collations)
        if (c.id == id)
            return &c;
    return nullptr;
}

// The error number and SQLSTATE MySQL answers each failure with.
void failure_code(failure f, uint16_t& code, std::string_view& state)
{
    switch (f)
    {
    case failure::too_many_connections: code = 1040; state = "08004"; return;
    case failure::auth_failed: code = 1045; state = "28000"; return;
    case failure::not_authorized: code = 1045; state = "28000"; return;
    case failure::no_database: code = 1049; state = "42000"; return;
    case failure::canceled: code = 1317; state = "70100"; return;
    case failure::timeout: code = 3024; state = "HY000"; return;
    case failure::shutting_down: code = 1053; state = "08S01"; return;
    case failure::server_lost: code = 2013; state = "HY000"; return;
    case failure::no_server: code = 2003; state = "HY000"; return;
    case failure::not_supported: code = 1235; state = "42000"; return;
    case failure::refused: code = 1105; state = "HY000"; return;
    case failure::protocol_violation: code = 1047; state = "08S01"; return;
    case failure::blocked: code = 1129; state = "HY000"; return;
    }
    code = 1105;
    state = "HY000";
}

std::string_view failure_text(failure f)
{
    switch (f)
    {
    case failure::too_many_connections: return "Too many connections";
    case failure::auth_failed: return "Access denied";
    case failure::not_authorized: return "Access denied";
    case failure::no_database: return "Unknown database";
    case failure::canceled: return "Query execution was interrupted";
    case failure::timeout: return "Query execution was interrupted, maximum statement execution time exceeded";
    case failure::shutting_down: return "Server shutdown in progress";
    case failure::server_lost: return "Lost connection to MySQL server during query";
    case failure::no_server: return "Can't connect to MySQL server";
    case failure::not_supported: return "This version of MySQL doesn't yet support this";
    case failure::refused: return "Refused";
    case failure::protocol_violation: return "Unknown command";
    case failure::blocked: return "Host is blocked because of many connection errors";
    }
    return "error";
}

// A value as SET takes it again: a number or ON/OFF as it is, anything else quoted.
void append_value(std::string& out, std::string_view v)
{
    bool bare = !v.empty() && v.size() < 32;
    for (const char c : v)
        if (!((c >= '0' && c <= '9') || c == '-' || c == '.'))
            bare = false;
    if (bare || v == "ON" || v == "OFF")
    {
        out.append(v);
        return;
    }
    out += '\'';
    for (const char c : v)
    {
        if (c == '\'' || c == '\\')
            out += '\\';
        out += c;
    }
    out += '\'';
}

// The whole packets at the front of what the core holds, each given to `f(payload, seq, wire)` until it says stop;
// how many bytes they took, or npos for a packet over the bound. What is left the core keeps and hands in again.
template <class F>
size_t consume(std::string_view in, std::string& scratch, F&& f)
{
    size_t used = 0;
    for (;;)
    {
        const std::string_view rest = in.substr(used);
        size_t len = 0;
        uint8_t seq = 0;
        const size_t n = my::whole_packet(rest, len, seq);
        if (n == 0)
            return rest.size() > max_held ? std::string_view::npos : used;
        const std::string_view p = my::payload_of(rest.substr(0, n), scratch);
        used += n;
        if (!f(p, seq, rest.substr(0, n)))
            return used;
    }
}

class my_adapter;
class my_server;

// The session state a client asked for, which a server connection is brought up to on binding.
struct session_state
{
    std::string schema;
    std::vector<std::pair<std::string, std::string>> vars;   // name, value as the server reported it

    void set(std::string_view name, std::string_view value)
    {
        for (auto& [n, v] : vars)
            if (n == name)
            {
                v.assign(value);
                return;
            }
        vars.emplace_back(name, value);
    }
    const std::string* find(std::string_view name) const
    {
        for (const auto& [n, v] : vars)
            if (n == name)
                return &v;
        return nullptr;
    }
    // Whether every variable `server` changed holds the same value here.
    bool covers(const session_state& server) const
    {
        for (const auto& [n, v] : server.vars)
        {
            const std::string* mine = find(n);
            if (!mine || *mine != v)
                return false;
        }
        return true;
    }
};

// The variant and capabilities of the server a pool's connections reach, learned from their greetings.
struct backend
{
    bool known{false};
    bool mariadb{false};
    std::string version{"8.4.0"};
    uint64_t caps{server_ask | my::cap::ssl};
    uint8_t charset{255};
};

class my_adapter final : public adapter
{
public:
    my_adapter()
    {
        std::string why;
        m_have_key = m_key.generate(why);
    }

    const char* name() const override { return "mysql"; }
    uint16_t default_port() const override { return 3306; }
    std::unique_ptr<client_session> open_client(client_core& core) override;
    std::unique_ptr<server_session> open_server(server_core& core) override;
    // MariaDB has no super_read_only.
    std::string_view role_query() const override
    {
        return m_backend.mariadb ? "SELECT @@global.read_only" : "SELECT @@global.read_only OR @@global.super_read_only";
    }
    bool is_primary(std::string_view first_column) const override { return first_column == "0"; }
    std::string unix_name(uint16_t) const override { return {}; }
    bool is_console(std::string_view database) const override { return database == "socketley"; }
    void value_json(uint32_t type, std::string_view text, std::string& out) const override
    {
        // A value a statement of the core's own read as text; its column's flags are not known here.
        const my::column_type t{static_cast<my::field_type>(type), 0, 0, 0, 0};
        if (!my::text_to_json(t, text, false, out))
        {
            std::string q;
            my::text_to_json({my::field_type::var_string, 0, 0, 0, 0}, text, false, q);
            out += q;
        }
    }
    std::string_view type_name(uint32_t type) const override { return my::type_name(static_cast<my::field_type>(type)); }
    std::string_view notify_sql() const override { return {}; }

    backend& server() { return m_backend; }
    analysis_cache& analyses() { return m_analyses; }
    const auth::rsa_key* key() const { return m_have_key ? &m_key : nullptr; }

    // caching_sha2_password's cache: SHA256(SHA256(pw)) of a user after a full sign-in, with the credential it was
    // checked against, so a password changed in --users is never let in by the old one's entry.
    const std::string* cached(std::string_view user, std::string_view credential)
    {
        const auto it = m_cache.find(std::string(user));
        if (it == m_cache.end())
            return nullptr;
        if (it->second.first != credential)
        {
            m_cache.erase(it);
            return nullptr;
        }
        return &it->second.second;
    }
    void cache(std::string_view user, std::string_view credential, std::string verifier)
    {
        // Bounded as the rest of the pooler's tables: past it the cache starts again.
        if (m_cache.size() >= 10000)
            m_cache.clear();
        m_cache[std::string(user)] = {std::string(credential), std::move(verifier)};
    }

private:
    backend m_backend;
    analysis_cache m_analyses{dialect::mysql};
    auth::rsa_key m_key;
    bool m_have_key{false};
    std::unordered_map<std::string, std::pair<std::string, std::string>> m_cache;
};

// ── the client's side ────────────────────────────────────────────────────────

class my_client final : public client_session
{
public:
    my_client(my_adapter& a, client_core& core) : m_a(a), m_core(core) {}

    void greet();

    size_t client_bytes(std::string_view bytes) override;
    size_t compressed_bytes(std::string_view bytes);
    void accepted(std::string_view cancel_key) override;
    void bound(server_session& server) override;
    void unbound() override;
    void fail(failure f, std::string_view detail, bool fatal) override;
    tx_state state() const override { return m_tx; }
    void answer_rows(const std::string_view* names, size_t columns, const std::string_view* cells, size_t rows,
                     std::string_view tag) override;

    // An OK for the command whose number was `seq`, from the server session where it answers for itself.
    void answer_ok(uint8_t seq) { ok(static_cast<uint8_t>(seq + 1)); }
    void answer_err(uint8_t seq, std::string_view packet) { send(packet, static_cast<uint8_t>(seq + 1)); }
    // From the server session: a statement this client prepared got `server_id`; the id the client is given.
    uint32_t prepared(const std::string& text, const my::prepare_ok& po);
    // From the server session: a response for this client's command ended with `status`.
    void response_done(uint16_t status, const my::ok_packet* ok);
    // Bytes for this client from its server, the sequence numbers already its own.
    // Bytes for the client, in compressed packets once it asked for compression.
    void out(std::string_view bytes);
    // The same through `core`, the server session's, which the core's buffer lending goes by.
    void out_via(server_core& core, std::string_view bytes);
    bool compressing() const { return m_compress; }
    uint64_t caps() const { return m_caps; }
    session_state& wanted() { return m_state; }
    bool multi_statements() const { return m_multi; }
    void tracked(const my::ok_packet& ok);
    void server_error(std::string_view packet, uint8_t seq);
    my_server* server() const { return m_server; }

private:
    enum class phase : uint8_t { greeted, tls, auth, checking, signed_in, command, closed };
    enum class method : uint8_t { none, sha2, native, clear };

    bool on_packet(std::string_view p, uint8_t seq, std::string_view wire);
    void on_answer(std::string_view p, uint8_t seq);
    void on_auth(std::string_view p, uint8_t seq);
    void on_command(std::string_view p, uint8_t seq, std::string_view wire);
    void begin_sha2(std::string_view scramble, uint8_t seq);
    void native(std::string_view scramble);
    void switch_to(std::string_view plugin, uint8_t seq);
    void check(std::string password);
    void admit(std::string_view how);
    void send(std::string_view payload, uint8_t seq);
    void err(uint16_t code, std::string_view state, std::string_view message, uint8_t seq);
    void ok(uint8_t seq, uint64_t affected = 0, uint64_t last_id = 0);
    void forward(std::string_view wire, my::command cmd, uint8_t seq, std::string text = {});
    void dispatch(my::command cmd, uint8_t seq, std::string_view wire, const std::string& text);
    bool local_answer(std::string_view normalized, uint8_t seq);
    bool is_kill(std::string_view text, uint8_t seq);
    void bad(std::string_view why);

public:
    // The prelude of a binding was answered: the commands kept for the server go to it.
    void send_held();
    void prelude_failed(std::string_view message);

private:

    my_adapter& m_a;
    client_core& m_core;
    std::string m_scratch;
    phase m_phase{phase::greeted};
    method m_method{method::none};
    std::string m_nonce;
    uint64_t m_caps{0};
    uint8_t m_charset{0};
    uint8_t m_seq{0};   // the next sequence number this side writes in the connection phase
    std::string m_user, m_database, m_application, m_plugin, m_credential;
    std::unique_ptr<auth::sha2_server> m_sha2;
    session_state m_state;
    bool m_multi{true};
    tx_state m_tx{tx_state::idle};
    my_server* m_server{nullptr};
    bool m_waiting{false};          // want_server asked, bound not yet
    struct held
    {
        my::command cmd;
        uint8_t seq;
        std::string bytes;
        std::string text;   // the statement of a prepare or an execution
    };
    // A statement this client prepared, by the id the adapter gave it: the server's ids are each connection's own.
    struct client_stmt
    {
        std::string text;
        uint16_t params{0};
        std::string types;   // the parameter types of its last execution that sent them
    };
    std::unordered_map<uint32_t, client_stmt> m_stmts;
    uint32_t m_next_stmt{1};
    uint32_t m_last_stmt{0};
    std::deque<held> m_held;        // whole command packets kept until a server is bound
    uint64_t m_last_insert_id{0};
    uint8_t m_cmd_seq{1};           // the number the answer to the command under way begins with
    std::string m_groups;
    std::string m_text;             // the statement of the prepared command under way
    bool m_compress{false};         // CLIENT_COMPRESS: every packet after the sign-in in compressed packets
    std::string m_plain;            // what compressed packets opened to, not used yet
    std::string m_zout;
    uint8_t m_cseq{0};              // the compressed packets' own sequence number
    std::string m_native;           // the account's mysql-native= verifier
    std::string m_tables;
    std::string m_last_gtid;
    std::shared_ptr<bool> m_alive{std::make_shared<bool>(true)};

    friend class my_server;

public:
    ~my_client() override;
};

// ── the server's side ────────────────────────────────────────────────────────

class my_server final : public server_session
{
public:
    my_server(my_adapter& a, server_core& core) : m_a(a), m_core(core) {}

    void start(std::string_view user, std::string_view database, std::string_view password,
               std::string_view variant) override;
    size_t server_bytes(std::string_view bytes) override;
    void reset() override;
    void abort_tx() override;
    std::string cancel_request(std::string_view key) const override;
    bool cancel_is_query() const override { return true; }
    void query(std::string_view sql, const query_param* params, size_t n, query_sink& sink) override;

    // The client this connection serves now, or none.
    void attach(my_client* c) { m_client = c; }
    my_client* client() const { return m_client; }
    const session_state& current() const { return m_state; }
    // A command the bound client sent, whose answer goes to it; `seq` the number the client gave the command.
    void expect(my::command cmd, uint8_t seq, std::string text = {})
    {
        m_queue.push_back({cmd, false, seq, nullptr, std::move(text)});
    }
    // A command of the bound client's, sent in order: a statement's id made this connection's, the statement
    // prepared here first where it is not (what follows waits for that), its parameter types sent where this
    // connection has none for it.
    void client_command(my::command cmd, uint8_t seq, std::string_view wire, const std::string& text,
                        uint16_t params, std::string_view types);
    // Commands of the adapter's own whose answers are swallowed, sent before the client's held ones.
    void prelude(std::string_view packets, size_t commands)
    {
        for (size_t i = 0; i < commands; ++i)
            m_queue.push_back({my::command::query, true, 0});
        m_core.to_server(packets);
    }
    bool busy() const { return !m_queue.empty(); }
    // A reset is on its way: what the connection holds is what it signed in with.
    void forget()
    {
        m_state = session_state{};
        m_state.schema = m_database;
        m_prepared.clear();
        m_prepared_text.clear();
        m_typed.clear();
    }

private:
    enum class phase : uint8_t { greeting, auth, tracking, ready, resetting, closed };
    enum class rstate : uint8_t { first, columns, rows, prep_params, prep_columns, field_list };

    struct pending
    {
        my::command cmd;
        bool swallow;
        uint8_t seq;
        query_sink* sink{nullptr};   // a statement of the core's own, whose rows go to it
        std::string text{};          // a COM_STMT_PREPARE's statement
    };

    struct action
    {
        my::command cmd;
        uint8_t seq;
        std::string wire, text, types;
        uint16_t params;
    };
    void prepared_here(const std::string& text, uint32_t id);
    void run(const action& a);
    void drain();
    void reprepared(bool ok, std::string_view err_packet);

    void on_query_packet(std::string_view p);

    bool on_packet(std::string_view p, uint8_t seq, std::string_view wire);
    void on_greeting(std::string_view p);
    void on_auth(std::string_view p, uint8_t seq);
    void on_response(std::string_view p, uint8_t seq, std::string_view wire);
    void command_done(const my::ok_packet* ok, std::string_view err_packet);
    void column_group_end(bool insert_eof);
    void send_tracking();
    // A packet of the answer for the client, its number made the client's; an OK loses the session state the
    // client did not ask for.
    void to_client(std::string_view p, std::string_view wire, uint8_t seq, bool ok = false);
    void send_built(std::string_view payload);
    void eof_to_client(uint16_t status);
    void learn(const my::ok_packet& ok);

    my_adapter& m_a;
    server_core& m_core;
    std::string m_scratch;
    std::string m_variant;
    phase m_phase{phase::greeting};
    std::string m_user, m_database, m_password;
    std::unique_ptr<auth::client> m_auth;
    uint64_t m_caps{0};
    bool m_mariadb{false};
    uint32_t m_thread{0};
    uint8_t m_seq{0};
    session_state m_state;
    my_client* m_client{nullptr};
    std::deque<pending> m_queue;
    rstate m_r{rstate::first};
    uint64_t m_left{0};       // column definitions still to come
    uint64_t m_cols{0}, m_params{0};
    uint64_t m_rows{0};
    uint16_t m_status{my::status::autocommit};
    uint8_t m_client_seq{0};  // the next number the client sees in the answer under way
    bool m_in_cmd{false};     // an answer is under way, its numbering begun
    size_t m_reset_pending{0};
    std::vector<std::string> m_qnames;
    std::vector<uint32_t> m_qtypes;
    std::vector<my::value_view> m_qrow;
    std::vector<std::string_view> m_qvals;
    bool m_abort_pending{false};
    std::string m_prelude_error;
    // Statements prepared on this connection by their whole text, their ids, and those whose types it was sent.
    std::unordered_map<std::string, uint32_t, string_hash, string_equal> m_prepared;
    std::unordered_map<uint32_t, std::string> m_prepared_text;
    std::unordered_set<uint32_t> m_typed;
    uint32_t m_last_prepare{0};
    bool m_deferring{false};      // a statement is being prepared again: the client's commands wait behind it
    std::deque<action> m_actions;
    std::string m_out;

public:
    ~my_server() override
    {
        if (m_client && m_client->m_server == this)
            m_client->m_server = nullptr;
    }
};

my_client::~my_client()
{
    *m_alive = false;
    if (m_server && m_server->client() == this)
        m_server->attach(nullptr);
}

// ── client: connection phase ─────────────────────────────────────────────────

void my_client::send(std::string_view payload, uint8_t seq)
{
    std::string pkt;
    pkt.reserve(payload.size() + my::header_bytes);
    my::append_packet(pkt, payload, seq);
    out(pkt);
}

void my_client::err(uint16_t code, std::string_view state, std::string_view message, uint8_t seq)
{
    std::string p;
    my::build_err(p, m_caps ? m_caps : my::cap::protocol_41, code, state, message);
    send(p, seq);
}

void my_client::ok(uint8_t seq, uint64_t affected, uint64_t last_id)
{
    my::ok_packet o;
    o.affected_rows = affected;
    o.last_insert_id = last_id;
    o.status = m_tx == tx_state::in_tx ? my::status::in_trans : my::status::autocommit;
    if (const std::string* ac = m_state.find("autocommit"); ac && *ac == "OFF")
        o.status &= static_cast<uint16_t>(~my::status::autocommit);
    std::string p;
    my::build_ok(p, m_caps, o);
    send(p, seq);
}

void my_client::bad(std::string_view why)
{
    m_phase = phase::closed;
    m_core.violation(why);
}

void my_client::greet()
{
    m_nonce = auth::make_nonce();
    const backend& b = m_a.server();
    my::handshake h;
    h.server_version = b.version;
    h.connection_id = m_core.connection_id();
    std::copy(m_nonce.begin(), m_nonce.end(), h.nonce_bytes.begin());
    h.nonce_len = static_cast<uint8_t>(m_nonce.size());
    h.caps = (b.caps & client_offer) | my::cap::protocol_41 | my::cap::secure_connection | my::cap::plugin_auth;
    if (b.mariadb)
        h.caps &= ~my::cap::long_password;
    if (m_core.tls_available())
        h.caps |= my::cap::ssl;
    else
        h.caps &= ~my::cap::ssl;
    h.charset = b.charset;
    h.status = my::status::autocommit;
    h.plugin = auth::caching_sha2_password;
    std::string p;
    my::build_handshake(p, h);
    m_caps = h.caps;   // until the client answers, the bits ERR is written with
    send(p, 0);
}

size_t my_client::client_bytes(std::string_view bytes)
{
    if (m_phase == phase::closed)
        return bytes.size();
    if (m_compress)
        return compressed_bytes(bytes);
    const size_t used = consume(bytes, m_scratch, [this](std::string_view p, uint8_t seq, std::string_view wire) {
        return on_packet(p, seq, wire);
    });
    if (used == std::string_view::npos)
    {
        bad("a packet over 64 MiB");
        return bytes.size();
    }
    return used;
}

size_t my_client::compressed_bytes(std::string_view bytes)
{
    // Whole compressed packets opened onto what is not used yet, then that worked off as plain packets.
    size_t used = 0;
    for (;;)
    {
        const size_t in_plain = consume(m_plain, m_scratch, [this](std::string_view p, uint8_t seq, std::string_view wire) {
            return on_packet(p, seq, wire);
        });
        if (in_plain == std::string_view::npos)
        {
            bad("a packet over 64 MiB");
            return bytes.size();
        }
        m_plain.erase(0, in_plain);
        if (m_phase == phase::closed || m_waiting)
            return used;
        my::compressed_head h;
        const std::string_view rest = bytes.substr(used);
        if (!my::peek_compressed(rest, h) || rest.size() - my::compressed_header_bytes < h.len)
            return used;
        if (!my::open_compressed(h, rest.substr(my::compressed_header_bytes, h.len), m_plain, max_held))
        {
            bad("a compressed packet that does not open");
            return bytes.size();
        }
        m_cseq = static_cast<uint8_t>(h.seq + 1);
        used += my::compressed_header_bytes + h.len;
    }
}

void my_client::out(std::string_view bytes)
{
    if (!m_compress)
    {
        m_core.to_client(bytes);
        return;
    }
    m_zout.clear();
    m_cseq = my::append_compressed(m_zout, bytes, m_cseq);
    m_core.to_client(m_zout);
}

void my_client::out_via(server_core& core, std::string_view bytes)
{
    if (!m_compress)
    {
        core.to_client(bytes);
        return;
    }
    m_zout.clear();
    m_cseq = my::append_compressed(m_zout, bytes, m_cseq);
    core.to_client(m_zout);
}

bool my_client::on_packet(std::string_view p, uint8_t seq, std::string_view wire)
{
    switch (m_phase)
    {
    case phase::greeted:
    case phase::tls:
        on_answer(p, seq);
        break;
    case phase::auth:
        on_auth(p, seq);
        break;
    case phase::checking:
    case phase::signed_in:
        // Nothing may come before OK; a client that sends anyway broke the protocol.
        bad("a packet before the sign-in was answered");
        return false;
    case phase::command:
        on_command(p, seq, wire);
        // The core hands in nothing more until want_server is answered: the rest stays with it.
        return m_phase == phase::command && !m_waiting;
    case phase::closed:
        return false;
    }
    // After an SSL request the bytes are TLS's; during a check nothing may come.
    return m_phase != phase::closed && m_phase != phase::tls && m_phase != phase::checking;
}

void my_client::on_answer(std::string_view p, uint8_t seq)
{
    my::handshake_response r;
    std::string why;
    m_seq = static_cast<uint8_t>(seq + 1);
    if (!my::read_handshake_response(p, m_caps, r, why))
    {
        err(1043, "08S01", "Bad handshake", m_seq);
        bad(why);
        return;
    }
    if (r.ssl_request)
    {
        if (m_phase == phase::tls || !(m_caps & my::cap::ssl) || !m_core.start_tls({}))
        {
            err(1043, "08S01", "Bad handshake", m_seq);
            bad("an SSL request the greeting did not offer");
            return;
        }
        m_phase = phase::tls;
        return;
    }
    m_caps &= r.caps;
    m_multi = (m_caps & my::cap::multi_statements) != 0;
    m_charset = r.charset;
    m_user.assign(r.user);
    m_database.assign(r.database);
    m_plugin.assign(r.plugin.empty() ? auth::native_password : r.plugin);
    std::string_view attrs = r.attrs, k, v;
    while (my::next_attr(attrs, k, v))
        if (k == "program_name")
            m_application.assign(v.substr(0, 64));
    if (!m_core.may_sign_in())
    {
        fail(failure::blocked, {}, true);
        return;
    }
    // The handshake's collation, which the pool's connections were opened with only when it is theirs.
    if (m_charset != m_a.server().charset)
    {
        if (const collation* c = collation_of(m_charset))
        {
            m_state.set("character_set_client", c->charset);
            m_state.set("character_set_connection", c->charset);
            m_state.set("character_set_results", c->charset);
            m_state.set("collation_connection", c->name);
        }
    }
    const client_credential cred = m_core.credential_of(m_user);
    m_credential = cred.scram_sha256;
    m_phase = phase::auth;
    if (!cred.known)
    {
        // An account --users does not hold signs in with an idp token as its password, in clear over TLS alone.
        if (m_core.is_tls() || m_core.is_local())
            switch_to(auth::clear_password, m_seq);
        else
        {
            m_core.sign_in_failed(m_user, "unknown");
            fail(failure::auth_failed, {}, true);
        }
        return;
    }
    if (m_plugin == auth::native_password && !cred.mysql_native.empty())
    {
        m_native = cred.mysql_native;
        // A client that sent no scramble with its answer is asked for it, as MySQL asks.
        if (r.auth.empty())
        {
            switch_to(auth::native_password, m_seq);
            return;
        }
        native(r.auth);
        return;
    }
    if (m_plugin == auth::caching_sha2_password)
    {
        begin_sha2(r.auth, m_seq);
        return;
    }
    switch_to(auth::caching_sha2_password, m_seq);
}

void my_client::native(std::string_view scramble)
{
    m_method = method::native;
    if (auth::native_check(m_native, m_nonce, scramble))
        admit(auth::native_password);
    else
    {
        m_core.sign_in_failed(m_user, auth::native_password);
        fail(failure::auth_failed, {}, true);
    }
}

void my_client::switch_to(std::string_view plugin, uint8_t seq)
{
    m_plugin.assign(plugin);
    m_method = plugin == auth::clear_password ? method::clear
               : plugin == auth::native_password ? method::native
                                                 : method::sha2;
    std::string data(m_nonce);
    data += '\0';
    std::string p;
    my::build_auth_switch(p, plugin, data);
    send(p, seq);
    m_seq = static_cast<uint8_t>(seq + 1);
}

void my_client::begin_sha2(std::string_view scramble, uint8_t seq)
{
    m_method = method::sha2;
    m_sha2 = std::make_unique<auth::sha2_server>(m_nonce, m_core.is_tls() || m_core.is_local(), m_a.key());
    const auth::sha2_server::next n = m_sha2->first(scramble, m_a.cached(m_user, m_credential));
    switch (n)
    {
    case auth::sha2_server::next::fast_ok:
    {
        const std::string more(1, auth::sha2_fast_ok);
        std::string p;
        my::build_auth_more(p, more);
        send(p, seq);
        m_seq = static_cast<uint8_t>(seq + 1);
        admit(auth::caching_sha2_password);
        return;
    }
    case auth::sha2_server::next::full:
    {
        const std::string more(1, auth::sha2_full);
        std::string p;
        my::build_auth_more(p, more);
        send(p, seq);
        m_seq = static_cast<uint8_t>(seq + 1);
        return;
    }
    case auth::sha2_server::next::check:
        check(std::string());
        return;
    default:
        m_core.sign_in_failed(m_user, auth::caching_sha2_password);
        fail(failure::auth_failed, {}, true);
        return;
    }
}

void my_client::on_auth(std::string_view p, uint8_t seq)
{
    m_seq = static_cast<uint8_t>(seq + 1);
    if (m_method == method::clear)
    {
        std::string pw;
        if (!auth::from_clear_text(p, pw) || pw.empty())
        {
            m_core.sign_in_failed(m_user, auth::clear_password);
            fail(failure::auth_failed, {}, true);
            return;
        }
        check(std::move(pw));
        return;
    }
    if (m_method == method::native)
    {
        native(p);
        return;
    }
    if (m_method == method::sha2 && !m_sha2)
    {
        // The answer to the auth switch: the scramble with this connection's nonce.
        begin_sha2(p, m_seq);
        return;
    }
    if (m_method != method::sha2 || !m_sha2)
    {
        bad("sign-in data that was not asked for");
        return;
    }
    switch (m_sha2->more(p))
    {
    case auth::sha2_server::next::key:
    {
        std::string out;
        my::build_auth_more(out, m_a.key()->public_pem());
        send(out, m_seq);
        m_seq = static_cast<uint8_t>(m_seq + 1);
        return;
    }
    case auth::sha2_server::next::check:
    {
        std::string pw = m_sha2->password();
        check(std::move(pw));
        return;
    }
    default:
        m_core.sign_in_failed(m_user, auth::caching_sha2_password);
        fail(failure::auth_failed, {}, true);
        return;
    }
}

void my_client::check(std::string password)
{
    m_phase = phase::checking;
    const std::string verifier = password.empty() ? std::string() : auth::sha2_verifier(password);
    m_core.check_password(m_user, password,
                          [this, alive = m_alive, verifier](bool good, std::string groups) {
                              if (!*alive || m_phase != phase::checking)
                                  return;
                              if (!good)
                              {
                                  m_core.sign_in_failed(m_user, m_plugin);
                                  fail(failure::auth_failed, {}, true);
                                  return;
                              }
                              if (!verifier.empty() && m_method == method::sha2)
                                  m_a.cache(m_user, m_credential, verifier);
                              m_groups = std::move(groups);
                              admit(m_method == method::clear ? "token" : "password");
                          });
}

void my_client::admit(std::string_view how)
{
    m_phase = phase::signed_in;
    m_sha2.reset();
    sign_in w;
    w.user = m_user;
    w.database = m_database;
    w.application = m_application;
    w.method.assign(how);
    w.groups = m_groups;
    if (m_caps & my::cap::found_rows)
        w.variant = "found_rows";
    m_core.signed_in(std::move(w));
}

void my_client::accepted(std::string_view)
{
    if (m_phase != phase::signed_in)
        return;
    m_phase = phase::command;
    if (!m_database.empty())
        m_state.schema = m_database;
    ok(m_seq);
    // Compression begins with the first command, the OK of the sign-in still plain.
    m_compress = (m_caps & my::cap::compress) != 0;
}

void my_client::fail(failure f, std::string_view detail, bool fatal)
{
    if (m_phase == phase::closed)
        return;
    uint16_t code = 0;
    std::string_view state;
    failure_code(f, code, state);
    std::string message(failure_text(f));
    if (f == failure::auth_failed || f == failure::not_authorized)
        message = "Access denied for user '" + m_user + "'";
    if (!detail.empty())
    {
        message += ": ";
        message.append(detail.substr(0, 512));
    }
    err(code, state, message, m_phase == phase::command ? m_cmd_seq : m_seq);
    m_waiting = false;
    m_held.clear();
    if (fatal)
    {
        m_phase = phase::closed;
        m_core.quit();
    }
}

// ── client: commands ─────────────────────────────────────────────────────────

void my_client::forward(std::string_view wire, my::command cmd, uint8_t seq, std::string text)
{
    if (m_server && !m_waiting)
    {
        dispatch(cmd, seq, wire, text);
        return;
    }
    m_held.push_back({cmd, seq, std::string(wire), std::move(text)});
}

void my_client::dispatch(my::command cmd, uint8_t seq, std::string_view wire, const std::string& text)
{
    uint16_t params = 0;
    std::string_view types;
    if (cmd == my::command::stmt_execute)
    {
        uint32_t id = 0;
        my::stmt_id_of(wire.substr(my::header_bytes), id);
        const auto it = m_stmts.find(id == 0xffffffff ? m_last_stmt : id);
        if (it == m_stmts.end())
            return;
        params = it->second.params;
        types = it->second.types;
    }
    m_server->client_command(cmd, seq, wire, text, params, types);
}

uint32_t my_client::prepared(const std::string& text, const my::prepare_ok& po)
{
    // Bounded as the server connections' statements are: past it the oldest ids stop being known.
    if (m_stmts.size() >= 10000)
        m_stmts.erase(m_stmts.begin());
    const uint32_t id = m_next_stmt++;
    if (m_next_stmt == 0xffffffff)
        m_next_stmt = 1;
    m_stmts[id] = {text, po.params, {}};
    m_last_stmt = id;
    return id;
}

bool my_client::local_answer(std::string_view normalized, uint8_t seq)
{
    // SELECT LAST_INSERT_ID() after the server connection went back to the pool: the client's own last id.
    if (normalized != "select last_insert_id()" || m_server)
        return false;
    std::string p;
    my::build_column_count(p, m_caps, 1);
    std::string out;
    uint8_t s = static_cast<uint8_t>(seq + 1);
    s = my::append_packet(out, p, s);
    my::column_def c;
    c.name = "LAST_INSERT_ID()";
    c.type = my::field_type::longlong;
    c.length = 21;
    c.charset = 63;
    c.flags = 0x81;   // NOT_NULL | BINARY
    p.clear();
    my::build_column_def(p, m_caps, c);
    s = my::append_packet(out, p, s);
    if (!(m_caps & my::cap::deprecate_eof))
    {
        p.clear();
        my::build_eof(p, m_caps, 0, my::status::autocommit);
        s = my::append_packet(out, p, s);
    }
    const std::string v = std::to_string(m_last_insert_id);
    const my::value_view row[] = {{v, false}};
    p.clear();
    my::build_text_row(p, row);
    s = my::append_packet(out, p, s);
    p.clear();
    if (m_caps & my::cap::deprecate_eof)
    {
        my::ok_packet o;
        o.status = my::status::autocommit;
        my::build_ok(p, m_caps, o, 0xfe);
    }
    else
        my::build_eof(p, m_caps, 0, my::status::autocommit);
    my::append_packet(out, p, s);
    this->out(out);
    return true;
}

namespace
{
session_change change_of(pin p)
{
    switch (p)
    {
    case pin::temp_table: return session_change::temp_table;
    case pin::advisory_lock:
    case pin::lock_tables: return session_change::advisory_lock;
    case pin::with_hold: return session_change::with_hold;
    case pin::load: return session_change::load;
    case pin::set_role: return session_change::role;
    case pin::listen: return session_change::listen;
    case pin::prepare_sql:
    case pin::user_variable: return session_change::prepared_sql;
    default: return session_change::other;
    }
}
}   // namespace

void my_client::on_command(std::string_view p, uint8_t seq, std::string_view wire)
{
    if (p.empty())
    {
        bad("an empty command");
        return;
    }
    m_cmd_seq = static_cast<uint8_t>(seq + 1);
    const auto cmd = static_cast<my::command>(static_cast<uint8_t>(p[0]));
    switch (cmd)
    {
    case my::command::quit:
        m_phase = phase::closed;
        m_core.quit();
        return;
    case my::command::ping:
        if (!m_server)
        {
            ok(m_cmd_seq);
            return;
        }
        break;
    case my::command::set_option:
    {
        // MULTI_STATEMENTS on or off for this client alone; the server connections keep theirs on.
        if (p.size() < 3)
        {
            bad("COM_SET_OPTION without its option");
            return;
        }
        m_multi = bytes::load16(p.data() + 1) == 0;
        std::string e;
        if (m_caps & my::cap::deprecate_eof)
        {
            my::ok_packet o;
            o.status = my::status::autocommit;
            my::build_ok(e, m_caps, o, 0xfe);
        }
        else
            my::build_eof(e, m_caps, 0, my::status::autocommit);
        send(e, m_cmd_seq);
        return;
    }
    case my::command::reset_connection:
        m_stmts.clear();
        m_state = session_state{};
        m_state.schema = m_database;
        m_last_insert_id = 0;
        if (!m_server)
        {
            ok(m_cmd_seq);
            return;
        }
        break;
    case my::command::change_user:
    case my::command::binlog_dump:
    case my::command::binlog_dump_gtid:
    case my::command::register_slave:
    case my::command::shutdown:
    case my::command::process_kill:
    case my::command::clone:
    case my::command::daemon:
    case my::command::connect:
    case my::command::delayed_insert:
    case my::command::table_dump:
    case my::command::connect_out:
        err(1235, "42000", "This command is not served through the pooler", m_cmd_seq);
        return;
    case my::command::stmt_close:
    {
        // The statement stays prepared on the server connections, for this client's next one of the same text.
        uint32_t id = 0;
        if (my::stmt_id_of(p, id))
            m_stmts.erase(id);
        return;
    }
    case my::command::stmt_fetch:
        // A cursor lives on its server connection.
        m_core.session_changed(session_change::prepared_sql);
        break;
    default:
        break;
    }

    statement_facts f;
    if (cmd == my::command::query)
    {
        my::query_view q;
        if (!my::read_query(p, m_caps, q))
        {
            bad("a malformed COM_QUERY");
            return;
        }
        const analysis& an = m_a.analyses().of(q.text);
        const statement_info& info = an.info;
        if (info.statements > 1 && !m_multi)
        {
            err(1064, "42000", "You have an error in your SQL syntax: more than one statement", m_cmd_seq);
            return;
        }
        if (local_answer(an.normalized, seq))
            return;
        if (is_kill(q.text, seq))
            return;
        f.text = q.text;
        f.normalized = an.normalized;
        f.fingerprint = info.fingerprint;
        f.kind = static_cast<uint8_t>(info.first);
        f.read_only = (info.read_only_candidate && !info.has_volatile_call) || info.begin_read_only;
        f.begins_tx = info.first == kind::begin;
        f.unanalysed = info.unanalysed;
        f.statements = info.statements;
        f.hint = info.hint;
        m_tables.clear();
        for (size_t i = 0; i < info.table_count; ++i)
        {
            if (!m_tables.empty())
                m_tables += ',';
            if (!info.tables[i].schema.empty())
                m_tables.append(info.tables[i].schema).append(".");
            m_tables.append(info.tables[i].name);
        }
        f.tables = m_tables;
        if (info.pins != pin::none)
            m_core.session_changed(change_of(info.pins));
    }
    else if (cmd == my::command::init_db)
        f.kind = static_cast<uint8_t>(kind::set);
    else
        f.kind = static_cast<uint8_t>(kind::other);

    std::string& text = m_text;
    text.clear();
    if (cmd == my::command::stmt_prepare || cmd == my::command::stmt_execute || cmd == my::command::stmt_reset ||
        cmd == my::command::stmt_send_long_data)
    {
        if (cmd == my::command::stmt_prepare)
            text.assign(p.substr(1));
        else
        {
            uint32_t id = 0;
            const auto it = my::stmt_id_of(p, id) ? m_stmts.find(id == 0xffffffff ? m_last_stmt : id) : m_stmts.end();
            if (it == m_stmts.end())
            {
                if (cmd != my::command::stmt_send_long_data)
                    err(1243, "HY000", "Unknown prepared statement handler given to the pooler", m_cmd_seq);
                return;
            }
            text = it->second.text;
            if (cmd == my::command::stmt_execute)
            {
                my::execute_view e;
                std::string why;
                if (!my::read_stmt_execute(p, m_caps, it->second.params, it->second.types, e, why))
                {
                    err(1210, "HY000", "Incorrect arguments to EXECUTE: " + why, m_cmd_seq);
                    return;
                }
                if (e.types_bound)
                    it->second.types.assign(e.types);
                if (e.flags != 0)
                    m_core.session_changed(session_change::prepared_sql);   // a cursor stays on its connection
            }
            if (cmd == my::command::stmt_send_long_data)
                m_core.session_changed(session_change::prepared_sql);
        }
        const analysis& an = m_a.analyses().of(text);
        f.text = text;
        f.normalized = an.normalized;
        f.fingerprint = an.info.fingerprint;
        f.kind = static_cast<uint8_t>(an.info.first);
        f.read_only = an.info.read_only_candidate && !an.info.has_volatile_call;
        f.unanalysed = an.info.unanalysed;
        if (an.info.pins != pin::none)
            m_core.session_changed(change_of(an.info.pins));
    }

    if (const judgement j = m_core.judge(f); j.refuse)
    {
        err(1105, "HY000", j.text.empty() ? std::string("refused by a rule") : j.text, m_cmd_seq);
        return;
    }
    forward(wire, cmd, seq, text);
    if (m_server && !m_waiting)
        m_core.statement(f);
    else if (!m_waiting)
    {
        m_waiting = true;
        m_core.want_server(f);
    }
}

namespace
{

// The next blank-separated word of `s`, a trailing ; left off.
std::string_view next_word(std::string_view& s)
{
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t' || s.front() == '\n' || s.front() == '\r'))
        s.remove_prefix(1);
    size_t n = 0;
    while (n < s.size() && s[n] != ' ' && s[n] != '\t' && s[n] != '\n' && s[n] != '\r' && s[n] != ';')
        ++n;
    const std::string_view w = s.substr(0, n);
    s.remove_prefix(n);
    while (!s.empty() && (s.front() == ';' || s.front() == ' ' || s.front() == '\n'))
        s.remove_prefix(1);
    return w;
}

bool word_is(std::string_view w, std::string_view kw)
{
    if (w.size() != kw.size())
        return false;
    for (size_t i = 0; i < w.size(); ++i)
        if ((w[i] | 0x20) != kw[i])
            return false;
    return true;
}

}   // namespace

bool my_client::is_kill(std::string_view text, uint8_t seq)
{
    // KILL [QUERY | CONNECTION] n: the numbers are the pooler's; the core finds a connection of the same user.
    std::string_view rest = text;
    const std::string_view a = next_word(rest);
    if (!word_is(a, "kill"))
        return false;
    std::string_view b = next_word(rest);
    bool query = false;
    if (word_is(b, "query") || word_is(b, "connection"))
    {
        query = word_is(b, "query");
        b = next_word(rest);
    }
    uint64_t n = 0;
    for (const char ch : b)
    {
        if (ch < '0' || ch > '9' || n > 0xffffffffu)
            return false;
        n = n * 10 + static_cast<uint64_t>(ch - '0');
    }
    if (b.empty() || !rest.empty())
        return false;
    const auto reply = static_cast<uint8_t>(seq + 1);
    if (n == m_core.connection_id())
    {
        if (query)
            ok(reply);
        else
        {
            err(1317, "70100", "Query execution was interrupted", reply);
            m_phase = phase::closed;
            m_core.quit();
        }
        return true;
    }
    if (m_core.kill(static_cast<uint32_t>(n), !query))
        ok(reply);
    else
        err(1094, "HY000", "Unknown thread id: " + std::to_string(n), reply);
    return true;
}

void my_client::answer_rows(const std::string_view* names, size_t columns, const std::string_view* cells, size_t rows,
                            std::string_view)
{
    // The statement the core answered itself was the first held: it never goes to a server.
    uint8_t s = m_cmd_seq;
    if (!m_held.empty())
    {
        s = static_cast<uint8_t>(m_held.front().seq + 1);
        m_held.pop_front();
    }
    m_waiting = false;
    std::string out, p;
    if (columns == 0)
    {
        my::ok_packet o;
        o.affected_rows = rows;
        o.status = my::status::autocommit;
        my::build_ok(p, m_caps, o);
        my::append_packet(out, p, s);
        this->out(out);
        return;
    }
    my::build_column_count(p, m_caps, columns);
    s = my::append_packet(out, p, s);
    for (size_t i = 0; i < columns; ++i)
    {
        my::column_def c;
        c.name = c.org_name = names[i];
        c.type = my::field_type::var_string;
        c.charset = 255;
        c.length = 1024;
        p.clear();
        my::build_column_def(p, m_caps, c);
        s = my::append_packet(out, p, s);
    }
    if (!(m_caps & my::cap::deprecate_eof))
    {
        p.clear();
        my::build_eof(p, m_caps, 0, my::status::autocommit);
        s = my::append_packet(out, p, s);
    }
    std::vector<my::value_view> row(columns);
    for (size_t r = 0; r < rows; ++r)
    {
        for (size_t i = 0; i < columns; ++i)
            row[i] = {cells[r * columns + i], false};
        p.clear();
        my::build_text_row(p, row);
        s = my::append_packet(out, p, s);
    }
    p.clear();
    if (m_caps & my::cap::deprecate_eof)
    {
        my::ok_packet o;
        o.status = my::status::autocommit;
        my::build_ok(p, m_caps, o, 0xfe);
    }
    else
        my::build_eof(p, m_caps, 0, my::status::autocommit);
    my::append_packet(out, p, s);
    this->out(out);
}

// ── client: binding ──────────────────────────────────────────────────────────

namespace
{

// One command packet, sequence 0, appended to `out`.
void command_packet(std::string& out, my::command cmd, std::string_view body)
{
    std::string p;
    p.reserve(body.size() + 1);
    p += static_cast<char>(cmd);
    p.append(body);
    my::append_packet(out, p, 0);
}

// The SET that tells a server connection to report every change of the session (plan 6.13).
std::string tracking_set(bool mariadb)
{
    std::string q = "SET SESSION session_track_system_variables='*', session_track_state_change=ON, "
                    "session_track_schema=ON";
    if (!mariadb)
        q += ", session_track_gtids=OWN_GTID, session_track_transaction_info=OFF";
    return q;
}

// Variables a server reports that are never set again: its own and the tracking the adapter keeps on.
bool replayed(std::string_view name)
{
    for (const std::string_view n : {"statement_id", "last_gtid", "gtid_seq_no", "redirect_url", "in_transaction",
                                     "error_count", "warning_count", "last_insert_id", "insert_id", "identity",
                                     "rand_seed1", "rand_seed2", "pseudo_thread_id", "gtid_next", "gtid_owned",
                                     "server_id", "session_track_gtids"})
        if (name == n)
            return false;
    return !name.starts_with("session_track_");
}

}   // namespace

void my_client::bound(server_session& server)
{
    auto* s = static_cast<my_server*>(&server);
    if (m_server == s && !m_waiting)
        return;
    m_server = s;
    s->attach(this);
    std::string pre;
    size_t n = 0;
    const session_state& cur = s->current();
    const bool reset = !m_state.covers(cur);
    if (reset)
    {
        // The connection holds what another client set: back to its state at sign-in, then this client's.
        command_packet(pre, my::command::reset_connection, {});
        command_packet(pre, my::command::query, tracking_set(m_a.server().mariadb));
        n += 2;
        s->forget();
    }
    std::string set;
    for (const auto& [name, value] : m_state.vars)
    {
        if (!replayed(name))
            continue;
        const std::string* theirs = reset ? nullptr : cur.find(name);
        if (theirs && *theirs == value)
            continue;
        set += set.empty() ? "SET SESSION " : ", ";
        set += name;
        set += " = ";
        append_value(set, value);
    }
    if (!set.empty())
    {
        command_packet(pre, my::command::query, set);
        ++n;
    }
    if (!m_state.schema.empty() && (reset || m_state.schema != cur.schema))
    {
        command_packet(pre, my::command::init_db, m_state.schema);
        ++n;
    }
    if (n > 0)
    {
        s->prelude(pre, n);
        return;   // the held commands go once the prelude has been answered
    }
    send_held();
}

void my_client::send_held()
{
    m_waiting = false;
    if (!m_server)
        return;
    auto kept = std::move(m_held);
    m_held.clear();
    for (const auto& h : kept)
        dispatch(h.cmd, h.seq, h.bytes, h.text);
}

void my_client::prelude_failed(std::string_view message)
{
    // The server would not take this client's state (a schema gone, a value refused): its command is answered so.
    const uint8_t seq = m_held.empty() ? m_cmd_seq : static_cast<uint8_t>(m_held.front().seq + 1);
    err(1105, "HY000", "the session could not be restored on a server connection: " + std::string(message), seq);
    m_held.clear();
    m_waiting = false;
}

void my_client::unbound()
{
    if (m_server && m_server->client() == this)
        m_server->attach(nullptr);
    m_server = nullptr;
}

void my_client::response_done(uint16_t status, const my::ok_packet* o)
{
    m_tx = (status & my::status::in_trans) ? tx_state::in_tx : tx_state::idle;
    if (!o)
        return;
    if (o->last_insert_id)
        m_last_insert_id = o->last_insert_id;
    tracked(*o);
}

void my_client::tracked(const my::ok_packet& o)
{
    if (o.session_state.empty())
        return;
    std::string_view s = o.session_state, d, a, b;
    my::track t;
    bool explained = false, changed = false;
    while (my::next_track(s, t, d))
    {
        switch (t)
        {
        case my::track::system_variables:
            if (my::read_track_variable(d, a, b))
            {
                explained = true;
                if (a.starts_with("session_track_"))
                    m_core.session_changed(session_change::other);
                else if (replayed(a))
                    m_state.set(a, b);
            }
            break;
        case my::track::schema:
            if (my::read_track_string(d, a))
            {
                explained = true;
                m_state.schema.assign(a);
            }
            break;
        case my::track::state_change:
            changed = true;
            break;
        case my::track::gtids:
            if (my::read_track_gtids(d, a))
                m_last_gtid.assign(a);
            break;
        default:
            break;
        }
    }
    // A change the server names but no variable or schema explains (a user variable, a temporary table, a lock).
    if (changed && !explained)
        m_core.session_changed(session_change::other);
}

// ── server: signing in ───────────────────────────────────────────────────────

void my_server::start(std::string_view user, std::string_view database, std::string_view password,
                      std::string_view variant)
{
    m_variant.assign(variant);
    m_user.assign(user);
    m_database.assign(database);
    m_password.assign(password);
    m_phase = phase::greeting;
}

size_t my_server::server_bytes(std::string_view bytes)
{
    if (m_phase == phase::closed)
        return bytes.size();
    const size_t used = consume(bytes, m_scratch, [this](std::string_view p, uint8_t seq, std::string_view wire) {
        return on_packet(p, seq, wire);
    });
    if (used == std::string_view::npos)
    {
        m_phase = phase::closed;
        m_core.failed(failure::protocol_violation, "the server sent a packet over 64 MiB");
        return bytes.size();
    }
    return used;
}

bool my_server::on_packet(std::string_view p, uint8_t seq, std::string_view wire)
{
    switch (m_phase)
    {
    case phase::greeting:
        on_greeting(p);
        break;
    case phase::auth:
        on_auth(p, seq);
        break;
    case phase::tracking:
    case phase::ready:
    case phase::resetting:
        on_response(p, seq, wire);
        break;
    case phase::closed:
        return false;
    }
    return m_phase != phase::closed;
}

void my_server::on_greeting(std::string_view p)
{
    my::handshake h;
    std::string why;
    if (!my::read_handshake(p, h, why))
    {
        m_phase = phase::closed;
        m_core.failed(failure::server_lost, why);
        return;
    }
    if (!(h.caps & my::cap::protocol_41) || !(h.caps & my::cap::plugin_auth))
    {
        m_phase = phase::closed;
        m_core.failed(failure::not_supported, "the server speaks no protocol 4.1 with sign-in plugins");
        return;
    }
    m_mariadb = h.mariadb();
    m_thread = h.connection_id;
    // The greeting every client of the pool gets repeats this server's: its version, variant and collation.
    backend& b = m_a.server();
    b.known = true;
    b.mariadb = m_mariadb;
    b.version.assign(h.server_version);
    b.caps = h.caps;
    b.charset = h.charset;
    m_caps = server_ask & h.caps;
    if (m_variant == "found_rows")
        m_caps |= my::cap::found_rows & h.caps;
    // TLS to the server where its --databases line asks for it: the SSL request, then the handshake, then the answer.
    uint8_t seq = 1;
    bool secure = false;
    if (m_core.tls_wanted())
    {
        if (!(h.caps & my::cap::ssl))
        {
            m_phase = phase::closed;
            m_core.failed(failure::not_supported, "the server offers no TLS");
            return;
        }
        m_caps |= my::cap::ssl;
        std::string req, pkt;
        my::build_ssl_request(req, m_caps, max_packet, h.charset);
        my::append_packet(pkt, req, seq++);
        m_core.to_server(pkt);
        if (!m_core.start_tls())
        {
            m_phase = phase::closed;
            m_core.failed(failure::not_supported, "no TLS to the server could be begun");
            return;
        }
        secure = true;
    }
    m_auth = std::make_unique<auth::client>(m_password, secure);
    std::string data;
    if (!m_auth->start(h.plugin, h.nonce(), data, why))
    {
        m_phase = phase::closed;
        m_core.failed(failure::auth_failed, why);
        return;
    }
    my::handshake_response r;
    r.caps = m_caps;
    r.max_packet = max_packet;
    r.charset = h.charset;
    r.user = m_user;
    r.auth = data;
    r.database = m_database;
    r.plugin = h.plugin;
    std::string attrs;
    my::append_lenenc_str(attrs, "_client_name");
    my::append_lenenc_str(attrs, "socketley");
    my::append_lenenc_str(attrs, "program_name");
    my::append_lenenc_str(attrs, "socketley-sql");
    r.attrs = attrs;
    std::string out;
    my::build_handshake_response(out, r);
    std::string pkt;
    my::append_packet(pkt, out, seq);
    m_core.to_server(pkt);
    m_phase = phase::auth;
}

void my_server::on_auth(std::string_view p, uint8_t seq)
{
    std::string why;
    my::auth_switch sw;
    std::string_view more;
    if (my::is_ok(p))
    {
        my::ok_packet o;
        my::read_ok(p, m_caps, o);
        m_status = o.status;
        m_auth.reset();
        m_password.clear();
        m_state = session_state{};
        m_state.schema = m_database;
        send_tracking();
        return;
    }
    if (my::is_err(p))
    {
        my::err_packet e;
        my::read_err(p, m_caps, e);
        m_phase = phase::closed;
        m_core.failed(failure::auth_failed, e.message);
        return;
    }
    std::string reply;
    if (my::read_auth_switch(p, sw))
    {
        std::string_view nonce = sw.data;
        if (!nonce.empty() && nonce.back() == '\0')
            nonce.remove_suffix(1);
        if (!m_auth->start(sw.plugin, nonce, reply, why))
        {
            m_phase = phase::closed;
            m_core.failed(failure::auth_failed, why);
            return;
        }
    }
    else if (my::read_auth_more(p, more))
    {
        const auth::client::next n = m_auth->more(more, reply, why);
        if (n == auth::client::next::fail)
        {
            m_phase = phase::closed;
            m_core.failed(failure::auth_failed, why);
            return;
        }
        if (n == auth::client::next::wait)
            return;
    }
    else
    {
        m_phase = phase::closed;
        m_core.failed(failure::protocol_violation, "the server sent a sign-in packet that is none");
        return;
    }
    std::string pkt;
    my::append_packet(pkt, reply, static_cast<uint8_t>(seq + 1));
    m_core.to_server(pkt);
}

void my_server::send_tracking()
{
    m_phase = phase::tracking;
    std::string pkt;
    command_packet(pkt, my::command::query, tracking_set(m_mariadb));
    m_queue.push_back({my::command::query, true, 0});
    m_core.to_server(pkt);
}

void my_server::reset()
{
    forget();
    m_phase = phase::resetting;
    std::string pkt;
    command_packet(pkt, my::command::reset_connection, {});
    command_packet(pkt, my::command::query, tracking_set(m_mariadb));
    if (!m_database.empty())
        command_packet(pkt, my::command::init_db, m_database);
    const size_t n = m_database.empty() ? 2 : 3;
    for (size_t i = 0; i < n; ++i)
        m_queue.push_back({my::command::query, true, 0});
    m_reset_pending = n;
    m_core.to_server(pkt);
}

void my_server::abort_tx()
{
    std::string pkt;
    command_packet(pkt, my::command::query, "ROLLBACK");
    m_queue.push_back({my::command::query, true, 0});
    m_abort_pending = true;
    m_core.to_server(pkt);
}

std::string my_server::cancel_request(std::string_view) const
{
    return "KILL QUERY " + std::to_string(m_thread);
}

// ── server: answers ──────────────────────────────────────────────────────────

void my_server::learn(const my::ok_packet& o)
{
    std::string_view s = o.session_state, d, a, b;
    my::track t;
    while (my::next_track(s, t, d))
    {
        if (t == my::track::system_variables && my::read_track_variable(d, a, b) && replayed(a))
            m_state.set(a, b);
        else if (t == my::track::schema && my::read_track_string(d, a))
            m_state.schema.assign(a);
    }
}

void my_server::to_client(std::string_view p, std::string_view wire, uint8_t seq, bool ok)
{
    if (!m_client || m_queue.empty() || m_queue.front().swallow)
        return;
    const uint64_t ccaps = m_client->caps();
    if (ok && !(ccaps & my::cap::session_track) && (m_caps & my::cap::session_track))
    {
        my::ok_packet o;
        if (my::read_ok(p, m_caps, o) && !o.session_state.empty())
        {
            std::string q;
            my::build_ok(q, ccaps, o, static_cast<uint8_t>(p[0]));
            send_built(q);
            return;
        }
    }
    if (seq == m_client_seq && !wire.empty())
    {
        m_client_seq = static_cast<uint8_t>(m_client_seq + p.size() / my::max_payload + 1);
        m_client->out_via(m_core, wire);
        return;
    }
    send_built(p);
}

void my_server::send_built(std::string_view payload)
{
    if (!m_client || m_queue.empty() || m_queue.front().swallow)
        return;
    m_out.clear();
    m_client_seq = my::append_packet(m_out, payload, m_client_seq);
    m_client->out_via(m_core, m_out);
}

void my_server::eof_to_client(uint16_t status)
{
    if (!m_client || m_queue.empty() || m_queue.front().swallow)
        return;
    std::string e;
    my::build_eof(e, m_client->caps(), 0, status);
    send_built(e);
}

void my_server::on_response(std::string_view p, uint8_t seq, std::string_view wire)
{
    if (m_queue.empty())
    {
        // Nothing was asked: an ERR the server sends before it goes (a shutdown, wait_timeout).
        my::err_packet e;
        const bool err = my::read_err(p, m_caps, e);
        m_phase = phase::closed;
        m_core.failed(failure::server_lost, err ? e.message : "the server sent what was not asked for");
        return;
    }
    const pending& q = m_queue.front();
    if (q.sink)
    {
        on_query_packet(p);
        return;
    }
    const uint64_t ccaps = m_client ? m_client->caps() : m_caps;
    const bool client_eof = !(ccaps & my::cap::deprecate_eof);
    const bool server_eof = !(m_caps & my::cap::deprecate_eof);
    if (!m_in_cmd)
    {
        m_in_cmd = true;
        m_client_seq = static_cast<uint8_t>(q.seq + 1);
        m_rows = 0;
    }
    switch (m_r)
    {
    case rstate::first:
    {
        if (my::is_err(p))
        {
            to_client(p, wire, seq);
            command_done(nullptr, p);
            return;
        }
        const my::command cmd = q.cmd;
        if (cmd == my::command::statistics)
        {
            to_client(p, wire, seq);
            command_done(nullptr, {});
            return;
        }
        if (cmd == my::command::stmt_prepare && my::is_ok(p))
        {
            my::prepare_ok po;
            if (!my::read_prepare_ok(p, m_caps, po))
            {
                m_phase = phase::closed;
                m_core.failed(failure::protocol_violation, "a malformed PREPARE answer");
                return;
            }
            if (q.swallow)
                m_last_prepare = po.stmt_id;
            else
            {
                // The client is given an id of its own; the server's is this connection's alone.
                prepared_here(q.text, po.stmt_id);
                std::string rewritten(p);
                const uint32_t cid = m_client ? m_client->prepared(q.text, po) : po.stmt_id;
                my::set_stmt_id(rewritten.data(), cid);
                to_client(rewritten, {}, seq);
            }
            m_params = po.params;
            m_cols = po.columns;
            m_left = m_params;
            if (m_params > 0)
                m_r = rstate::prep_params;
            else if (m_cols > 0)
            {
                m_left = m_cols;
                m_r = rstate::prep_columns;
            }
            else
                command_done(nullptr, {});
            return;
        }
        if (cmd == my::command::field_list)
        {
            m_r = rstate::field_list;
            on_response(p, seq, wire);
            return;
        }
        if (cmd == my::command::stmt_fetch)
        {
            m_r = rstate::rows;
            on_response(p, seq, wire);
            return;
        }
        if (my::is_ok(p) || (static_cast<uint8_t>(p[0]) == 0xfe && p.size() < 9))
        {
            my::ok_packet o;
            uint16_t w = 0, st = 0;
            if (my::read_ok(p, m_caps, o))
            {
                to_client(p, wire, seq, true);
                learn(o);
                m_rows += o.affected_rows;
                command_done(&o, {});
            }
            else if (my::read_eof(p, w, st))
            {
                to_client(p, wire, seq);
                o.status = st;
                command_done(&o, {});
            }
            else
            {
                m_phase = phase::closed;
                m_core.failed(failure::protocol_violation, "a malformed OK");
            }
            return;
        }
        if (static_cast<uint8_t>(p[0]) == 0xfb)
        {
            // LOCAL INFILE was never offered, so the server may not ask for a file.
            m_phase = phase::closed;
            m_core.failed(failure::protocol_violation, "the server asked for a local file");
            return;
        }
        uint64_t n = 0;
        bool follows = true;
        if (!my::read_column_count(p, m_caps, n, follows))
        {
            m_phase = phase::closed;
            m_core.failed(failure::protocol_violation, "a malformed result set");
            return;
        }
        to_client(p, wire, seq);
        m_left = n;
        m_r = rstate::columns;
        return;
    }
    case rstate::columns:
    case rstate::prep_params:
    case rstate::prep_columns:
    {
        if (m_left > 0)
        {
            to_client(p, wire, seq);
            if (--m_left > 0)
                return;
            if (!server_eof)
                column_group_end(client_eof);
            return;
        }
        // The EOF a server without DEPRECATE_EOF ends the definitions with.
        if (client_eof)
            to_client(p, wire, seq);
        column_group_end(false);
        return;
    }
    case rstate::rows:
    case rstate::field_list:
    {
        if (my::is_err(p))
        {
            to_client(p, wire, seq);
            command_done(nullptr, p);
            return;
        }
        if (!my::ends_rows(p, m_caps))
        {
            ++m_rows;
            to_client(p, wire, seq);
            return;
        }
        my::ok_packet o;
        uint16_t w = 0, st = 0;
        if (server_eof && my::read_eof(p, w, st))
            o.status = st, o.warnings = w;
        else if (!my::read_ok(p, m_caps, o))
        {
            m_phase = phase::closed;
            m_core.failed(failure::protocol_violation, "a malformed end of rows");
            return;
        }
        learn(o);
        if (client_eof == server_eof)
            to_client(p, wire, seq, !server_eof);
        else if (client_eof)
            eof_to_client(o.status);
        else
        {
            std::string q2;
            my::build_ok(q2, ccaps, o, 0xfe);
            send_built(q2);
        }
        if (o.status & my::status::more_results)
        {
            m_status = o.status;
            m_r = rstate::first;
            return;
        }
        command_done(&o, {});
        return;
    }
    }
}

void my_server::column_group_end(bool insert_eof)
{
    if (insert_eof)
        eof_to_client(m_status);
    if (m_r == rstate::columns)
        m_r = rstate::rows;
    else if (m_r == rstate::prep_params && m_cols > 0)
    {
        m_left = m_cols;
        m_r = rstate::prep_columns;
    }
    else
        command_done(nullptr, {});
}

void my_server::command_done(const my::ok_packet* o, std::string_view err)
{
    if (o)
        m_status = o->status;
    const pending q = m_queue.front();
    m_queue.pop_front();
    m_r = rstate::first;
    m_in_cmd = false;
    if (q.swallow && q.cmd == my::command::stmt_prepare)
    {
        if (err.empty())
            prepared_here(q.text, m_last_prepare);
        reprepared(err.empty(), err);
        return;
    }
    if (q.swallow)
    {
        if (!err.empty())
        {
            my::err_packet e;
            my::read_err(err, m_caps, e);
            if (m_phase == phase::tracking || m_phase == phase::resetting)
            {
                m_phase = phase::closed;
                m_core.failed(failure::server_lost, e.message);
                return;
            }
            // A client's state the server refused: the rest of the prelude is answered too, then the client told.
            if (m_prelude_error.empty())
                m_prelude_error.assign(e.message.empty() ? std::string_view("refused") : e.message);
        }
        if (!m_prelude_error.empty() && m_phase == phase::ready && !m_abort_pending &&
            (m_queue.empty() || !m_queue.front().swallow))
        {
            const std::string why = std::move(m_prelude_error);
            m_prelude_error.clear();
            if (m_client)
                m_client->prelude_failed(why);
            m_core.tx_end(tx_state::idle);
            return;
        }
        if (!m_prelude_error.empty())
            return;
        if (m_phase == phase::tracking)
        {
            m_phase = phase::ready;
            m_core.ready(std::to_string(m_thread));
            return;
        }
        if (m_phase == phase::resetting)
        {
            if (--m_reset_pending == 0)
            {
                m_phase = phase::ready;
                m_state = session_state{};
                m_state.schema = m_database;
                m_core.reset_done();
            }
            return;
        }
        if (m_abort_pending)
        {
            m_abort_pending = false;
            m_core.tx_end(tx_state::idle);
            return;
        }
        // The prelude of a binding: its last answer lets the client's held commands go.
        if ((m_queue.empty() || !m_queue.front().swallow) && m_client)
            m_client->send_held();
        return;
    }
    std::string_view cls;
    if (!err.empty())
    {
        my::err_packet e;
        if (my::read_err(err, m_caps, e) && e.sqlstate.size() == 5)
            cls = e.sqlstate.substr(0, 2);
        else
            cls = "HY";
    }
    if (m_client)
        m_client->response_done(m_status, o);
    m_core.statement_done(m_rows, cls);
    if (m_queue.empty())
        m_core.tx_end((m_status & my::status::in_trans) ? tx_state::in_tx : tx_state::idle);
}

// ── server: statements prepared across connections ───────────────────────────

void my_server::prepared_here(const std::string& text, uint32_t id)
{
    // Bounded as plan 9.3 says (500 a connection): the oldest is closed on the server, which answers nothing.
    if (m_prepared.size() >= 500 && !m_prepared.count(text))
    {
        const auto old = m_prepared_text.begin();
        std::string close("\x19", 1);
        bytes::append32(close, old->first);
        std::string pkt;
        my::append_packet(pkt, close, 0);
        m_core.to_server(pkt);
        m_prepared.erase(old->second);
        m_typed.erase(old->first);
        m_prepared_text.erase(old);
    }
    if (const auto it = m_prepared.find(text); it != m_prepared.end())
    {
        m_prepared_text.erase(it->second);
        m_typed.erase(it->second);
    }
    m_prepared[text] = id;
    m_prepared_text[id] = text;
}

void my_server::client_command(my::command cmd, uint8_t seq, std::string_view wire, const std::string& text,
                               uint16_t params, std::string_view types)
{
    m_actions.push_back({cmd, seq, std::string(wire), text, std::string(types), params});
    if (!m_deferring)
        drain();
}

void my_server::drain()
{
    while (!m_deferring && !m_actions.empty())
    {
        action a = std::move(m_actions.front());
        m_actions.pop_front();
        run(a);
    }
}

void my_server::run(const action& a)
{
    const std::string_view payload = std::string_view(a.wire).substr(my::header_bytes);
    switch (a.cmd)
    {
    case my::command::stmt_prepare:
        m_queue.push_back({a.cmd, false, a.seq, nullptr, a.text});
        m_core.to_server(a.wire);
        return;
    case my::command::stmt_execute:
    case my::command::stmt_reset:
    case my::command::stmt_send_long_data:
    {
        const auto it = m_prepared.find(a.text);
        if (it == m_prepared.end())
        {
            if (a.cmd == my::command::stmt_reset)
            {
                if (m_client)
                    m_client->answer_ok(a.seq);
                return;
            }
            if (a.cmd == my::command::stmt_send_long_data)
                return;
            // Prepared again here first; the execution and all behind it wait for its id.
            std::string prep;
            prep += static_cast<char>(my::command::stmt_prepare);
            prep += a.text;
            std::string pkt;
            my::append_packet(pkt, prep, 0);
            m_queue.push_back({my::command::stmt_prepare, true, 0, nullptr, a.text});
            m_core.to_server(pkt);
            m_deferring = true;
            m_actions.push_front(a);
            return;
        }
        const uint32_t sid = it->second;
        std::string out;
        if (a.cmd == my::command::stmt_execute)
        {
            my::execute_view e;
            std::string why;
            const bool parsed = my::read_stmt_execute(payload, m_caps, a.params, a.types, e, why);
            if (parsed && !e.types_bound && e.param_count > 0 && !m_typed.count(sid))
            {
                // This connection never had the types the client sent another: they go in again.
                std::string body(payload.substr(0, 10));
                body.append(e.null_bitmap);
                body += '\x01';
                body.append(a.types);
                body.append(e.values);
                my::set_stmt_id(body.data(), sid);
                my::append_packet(out, body, a.seq);
            }
            else
            {
                out = a.wire;
                my::set_stmt_id(out.data() + my::header_bytes, sid);
            }
            if (parsed && (e.types_bound || e.param_count > 0))
                m_typed.insert(sid);
            m_queue.push_back({a.cmd, false, a.seq});
        }
        else
        {
            out = a.wire;
            my::set_stmt_id(out.data() + my::header_bytes, sid);
            if (a.cmd == my::command::stmt_reset)
                m_queue.push_back({a.cmd, false, a.seq});
        }
        m_core.to_server(out);
        return;
    }
    default:
        m_queue.push_back({a.cmd, false, a.seq});
        m_core.to_server(a.wire);
        return;
    }
}

void my_server::reprepared(bool good, std::string_view err_packet)
{
    m_deferring = false;
    if (!good && !m_actions.empty())
    {
        // The execution waiting for it is answered with the server's refusal.
        const action a = std::move(m_actions.front());
        m_actions.pop_front();
        if (m_client)
            m_client->answer_err(a.seq, err_packet);
    }
    drain();
    if (m_queue.empty() && !m_deferring)
        m_core.tx_end((m_status & my::status::in_trans) ? tx_state::in_tx : tx_state::idle);
}

// ── server: the core's own statements ────────────────────────────────────────

void my_server::query(std::string_view sql, const query_param* params, size_t n, query_sink& sink)
{
    // Parameters go in as quoted literals where the text has ?, outside its quotes and comments.
    std::string text;
    text.reserve(sql.size() + n * 8);
    const bool backslash = !(m_status & my::status::no_backslash_escapes);
    size_t k = 0;
    char quote = 0;
    for (size_t i = 0; i < sql.size(); ++i)
    {
        const char c = sql[i];
        if (quote)
        {
            text += c;
            if (c == '\\' && backslash && quote != '`' && i + 1 < sql.size())
                text += sql[++i];
            else if (c == quote)
                quote = 0;
            continue;
        }
        if (c == '\'' || c == '"' || c == '`')
            quote = c;
        if (c == '?' && k < n)
        {
            const query_param& qp = params[k++];
            if (qp.null)
                text += "NULL";
            else
            {
                text += '\'';
                for (const char x : qp.text)
                {
                    if (x == '\'')
                        text += '\'';
                    else if (x == '\\' && backslash)
                        text += '\\';
                    text += x;
                }
                text += '\'';
            }
            continue;
        }
        text += c;
    }
    std::string pkt;
    command_packet(pkt, my::command::query, text);
    m_queue.push_back({my::command::query, false, 0, &sink});
    m_qnames.clear();
    m_qtypes.clear();
    m_r = rstate::first;
    m_core.to_server(pkt);
}

void my_server::on_query_packet(std::string_view p)
{
    query_sink& sink = *m_queue.front().sink;
    const auto finish = [&](bool good, std::string_view tag, uint64_t rows, std::string_view code,
                            std::string_view message, uint16_t status) {
        m_status = status;
        m_queue.pop_front();
        m_r = rstate::first;
        sink.done(good, tag, rows, code, message);
        if (m_queue.empty())
            m_core.tx_end((m_status & my::status::in_trans) ? tx_state::in_tx : tx_state::idle);
    };
    if (my::is_err(p))
    {
        my::err_packet e;
        my::read_err(p, m_caps, e);
        const std::string code = std::to_string(e.code);
        finish(false, {}, 0, code, e.message, m_status);
        return;
    }
    if (m_r == rstate::first)
    {
        my::ok_packet o;
        if (my::is_ok(p) && my::read_ok(p, m_caps, o))
        {
            learn(o);
            if (o.status & my::status::more_results)
                return;   // only the first result's rows are the core's; the rest are passed over
            finish(true, "OK", o.affected_rows, {}, {}, o.status);
            return;
        }
        uint64_t cols = 0;
        bool follows = true;
        if (!my::read_column_count(p, m_caps, cols, follows))
        {
            finish(false, {}, 0, "2027", "a malformed result set", m_status);
            return;
        }
        m_left = cols;
        m_rows = 0;
        m_r = rstate::columns;
        return;
    }
    if (m_r == rstate::columns)
    {
        if (m_left == 0)
        {
            // The EOF of a server without DEPRECATE_EOF.
            m_r = rstate::rows;
            return;
        }
        my::column_def c;
        if (!my::read_column_def(p, m_caps, c))
        {
            finish(false, {}, 0, "2027", "a malformed column definition", m_status);
            return;
        }
        m_qnames.emplace_back(c.name);
        m_qtypes.push_back(static_cast<uint32_t>(c.type));
        if (--m_left == 0)
        {
            std::vector<std::string_view> names(m_qnames.begin(), m_qnames.end());
            sink.columns(names.data(), m_qtypes.data(), names.size());
            if (m_caps & my::cap::deprecate_eof)
                m_r = rstate::rows;
        }
        return;
    }
    if (my::ends_rows(p, m_caps))
    {
        my::ok_packet o;
        uint16_t w = 0, st = 0;
        if (my::read_eof(p, w, st))
            o.status = st;
        else
            my::read_ok(p, m_caps, o);
        learn(o);
        if (o.status & my::status::more_results)
        {
            m_r = rstate::first;
            return;
        }
        finish(true, "SELECT", m_rows, {}, {}, o.status);
        return;
    }
    m_qrow.assign(m_qnames.size(), {});
    if (!my::read_text_row(p, m_qrow))
    {
        finish(false, {}, 0, "2027", "a malformed row", m_status);
        return;
    }
    m_qvals.resize(m_qrow.size());
    std::unique_ptr<bool[]> nulls(new bool[m_qrow.size()]);
    for (size_t i = 0; i < m_qrow.size(); ++i)
    {
        m_qvals[i] = m_qrow[i].bytes;
        nulls[i] = m_qrow[i].null;
    }
    ++m_rows;
    sink.row(m_qvals.data(), nulls.get(), m_qvals.size());
}

std::unique_ptr<client_session> my_adapter::open_client(client_core& core)
{
    auto c = std::make_unique<my_client>(*this, core);
    c->greet();
    return c;
}

std::unique_ptr<server_session> my_adapter::open_server(server_core& core)
{
    return std::make_unique<my_server>(*this, core);
}

}   // namespace

std::unique_ptr<adapter> make_mysql_adapter()
{
    return std::make_unique<my_adapter>();
}

}   // namespace socketley::sql
