// A sql runtime over several shards (plan sqldb_P61 8.1): each database is one shard's, shard 0 keeps socketley_global
// and gives the others its rows, and a connection that names another shard's database goes there after its startup
// packet -- its descriptor when it is plaintext, a socket pair this shard pumps through its TLS when it is not.
#include "sql_run.h"
#include "sql_nodes.h"
#include "db_keys.h"

#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstring>

#include "sql_instance.h"
#include "../../shared/crypto/mac.h"
#include "../../shared/ipc/call_markers.h"
#include "../../shared/ipc/shard_fanout.h"
#include "../../shared/net/unix_listener.h"
#include "../../shared/persist/paths.h"
#include "../../shared/runtime/runtime_manager.h"
#include "../../shared/util/byte_codec.h"
#include "../../shared/util/logging.h"
#include "../../shared/util/wall_clock.h"

namespace socketley::sql
{

namespace http = socketley::http;
using socketley::bytes::reader;
using socketley::bytes::writer;

namespace
{

// What a handed connection's bytes open with: the client's address and the TLS the giving shard had it with.
constexpr std::string_view handed_marker = "SQLH1\n";
// A session moved from a mirror: the same, then who it is and how many of the bytes replay its state unanswered.
constexpr std::string_view moved_marker = "SQLH2\n";
// A connection handed at its accept, before a byte was read, to the shard holding the fewest sessions.
constexpr std::string_view balanced_marker = "SQLH3\n";
// A database's shared pages, from its owner to a shard that reads it.
constexpr std::string_view pages_marker = "SQLP1\n";
// An hnsw graph's memfd, from the database's owner to a shard that reads it.
constexpr std::string_view graph_marker = "SQLG1\n";
// What a relayed connection may hold unsent either way before the other side waits for it.
constexpr size_t relay_window = 256u << 10;
constexpr size_t most_row = 16u << 20;

enum op : uint8_t
{
    op_rows = 'R',     // socketley_global's rows, shard 0 to the others
    op_ask = 'Q',      // a shard starting asks shard 0 for them
    op_write = 'W',    // rows a statement on another shard changes, to shard 0
    op_create = 'C',   // CREATE DATABASE, to shard 0
    op_copy = 'K',     // a template's files copied for CREATE DATABASE, to the template's shard
    op_drop = 'D',     // DROP DATABASE, to the database's shard
    op_cancel = 'X',   // a CancelRequest, to the shard in its process id's top byte
    op_cancel_moved = 'Y',   // the same, to every shard, for a session moved off the shard in its top byte
    op_pages = 'M',    // a shard asks a database's owner for its shared pages
    op_warm = 'V',     // pages a mirror read from the file, to the owner to bring into the shared frames
    op_unmirror = 'U', // DROP DATABASE: mirrors closed, their sessions counted (and ended when forced)
    op_node_leader = 'N',   // --nodes: the node that leads socketley_global, shard 0 to the others
    op_kill = 'L',     // MySQL's KILL of a connection this shard does not have, to every other shard
    op_sha2 = 'H',     // a caching_sha2_password verifier a full sign-in left, to every other shard
    op_park = 'P',     // a moving session's state too large to go with its descriptor, to the owner ahead of it
    op_graph = 'G',    // an hnsw read of a mirror, to the owner, whose graph answers with the nearest table keys
    op_graph_view = 'A',   // a mirror asks the owner for an hnsw graph's memfd, given through the shards' mailbox
    op_range = 'F',    // a range of a query's split, to a shard that mirrors its database
    op_range_cancel = 'Z',   // that range's query ended before it answered
    op_part = 'T',     // a statement of a session's participant, to the shard that owns the participant database
    op_part_end = 'E', // that session's participants ended, to every shard
    op_part_outcome = 'O',   // whether a commit over several shards committed, to its database's owner
    op_part_prepared = 'S',  // whether a participant still holds a gid prepared, to the participant's owner
    op_part_hold = 'B',      // --nodes: a database's commits over several shards held for a reader on another node
    op_part_unhold = 'b',    // and let go
    op_part_fresh = 'f',     // --nodes: a database's owner brings its copy up to its leader's commits (ReadIndex)
};

// The graph's hnsw index of `table` in the owner's catalog: the tree a mirror names may be one an older catalog had.
bool hnsw_index_of(const db::db_engine& e, db::tree_id table, db::tree_id tree)
{
    const auto v = e.ready() ? e.catalog_now() : nullptr;
    const db::relation_desc* rel = v ? v->by_tree(table) : nullptr;
    return rel && std::any_of(rel->indexes.begin(), rel->indexes.end(),
                              [tree](const db::index_desc& x) { return x.tree == tree && x.method == "hnsw"; });
}

void put_graph_ask(writer& w, const std::string& db, db::tree_id table, db::tree_id tree, db::vec::opclass c,
                   const std::vector<std::string>& options)
{
    w.bytes(db);
    w.u32(table);
    w.u32(tree);
    w.u32(c.type);
    w.u8(static_cast<uint8_t>(c.m));
    w.u32(static_cast<uint32_t>(options.size()));
    for (const std::string& x : options)
        w.bytes(x);
}

bool get_graph_ask(reader& r, std::string& db, uint32_t& table, uint32_t& tree, db::vec::opclass& c,
                   std::vector<std::string>& options)
{
    uint32_t type = 0, n = 0;
    uint8_t m = 0;
    if (!r.bytes(db, most_row) || !r.u32(table) || !r.u32(tree) || !r.u32(type) || !r.u8(m) ||
        m > static_cast<uint8_t>(db::vec::metric::jaccard) || !r.u32(n) || n > r.left() / 4)
        return false;
    c = {type, static_cast<db::vec::metric>(m)};
    options.resize(n);
    for (std::string& x : options)
        if (!r.bytes(x, 4096))
            return false;
    return true;
}

// A mirror's hnsw reads, searched on the owner's graph.
class graphs_at_owner final : public db::vec::remote_graphs
{
public:
    graphs_at_owner(sql_run& run, std::string db, std::shared_ptr<bool> alive)
        : m_run(run), m_db(std::move(db)), m_alive(std::move(alive))
    {
    }
    void search(db::tree_id table, db::tree_id tree, db::vec::opclass c, const std::vector<std::string>& options,
                std::string_view q, size_t ef, uint64_t oldest, std::shared_ptr<found> out,
                std::function<void()> done) override
    {
        if (!*m_alive)
        {
            out->exact = true;
            return done();
        }
        m_run.search_at_owner(m_db, table, tree, c, options, q, ef, oldest, std::move(out), std::move(done));
    }

private:
    sql_run& m_run;
    std::string m_db;
    std::shared_ptr<bool> m_alive;
};

// The most a range's rows may be; past it the range runs on the shard that asked.
constexpr size_t most_range = 64u << 20;

std::string frame(op o)
{
    std::string f(socketley::sql::shard_marker);
    f.push_back(static_cast<char>(o));
    return f;
}

void put_changes(writer& w, const std::vector<db::catalog_change>& ch)
{
    w.u32(static_cast<uint32_t>(ch.size()));
    for (const db::catalog_change& c : ch)
    {
        w.bytes(c.key);
        w.flag(c.row.has_value());
        w.bytes(c.row ? std::string_view(*c.row) : std::string_view{});
    }
}

bool get_changes(reader& r, std::vector<db::catalog_change>& out)
{
    uint32_t n = 0;
    if (!r.u32(n) || n > r.left())
        return false;
    out.reserve(n);
    for (uint32_t i = 0; i < n; ++i)
    {
        db::catalog_change c;
        bool has = false;
        std::string row;
        if (!r.bytes(c.key, most_row) || !r.flag(has) || !r.bytes(row, most_row))
            return false;
        if (has)
            c.row = std::move(row);
        out.push_back(std::move(c));
    }
    return true;
}

std::string encode_error(const db::db_error& e)
{
    writer w;
    w.flag(e.sqlstate.empty());
    if (!e.sqlstate.empty())
    {
        w.bytes(e.sqlstate);
        w.bytes(e.message);
        w.bytes(e.detail);
    }
    return w.take();
}

db::db_error decode_error(std::string_view in, uint32_t from)
{
    reader r(in);
    bool ok = false;
    db::db_error e;
    if (r.flag(ok) && (ok || (r.bytes(e.sqlstate, 16) && r.bytes(e.message, most_row) && r.bytes(e.detail, most_row))))
        return ok ? db::db_error{} : e;
    return {"57P03", "shard " + std::to_string(from) + " did not answer"};
}

void put_ask(writer& w, const db::fragment_ask& a)
{
    w.bytes(a.database);
    w.bytes(a.user);
    w.flag(a.superuser);
    w.u32(static_cast<uint32_t>(a.groups.size()));
    for (const auto& g : a.groups)
        w.bytes(g);
    w.u32(static_cast<uint32_t>(a.gucs.size()));
    for (const auto& [k, v] : a.gucs)
    {
        w.bytes(k);
        w.bytes(v);
    }
    w.bytes(a.sql);
    w.u32(static_cast<uint32_t>(a.param_types.size()));
    for (size_t i = 0; i < a.param_types.size(); ++i)
    {
        w.u32(a.param_types[i]);
        const bool has = i < a.params.size() && a.params[i];
        w.flag(has);
        w.bytes(has ? std::string_view(*a.params[i]) : std::string_view{});
    }
    w.u32(a.at.catalog_page);
    w.u64(a.at.commit_ts);
    w.u64(a.at.lsn);
    w.u64(a.version);
    w.u64(a.gen);
    w.u32(a.top);
    w.u64(a.print);
    w.bytes(a.lo);
    w.bytes(a.hi);
}

bool get_ask(reader& r, db::fragment_ask& a)
{
    uint32_t n = 0;
    if (!r.bytes(a.database, most_row) || !r.bytes(a.user, most_row) || !r.flag(a.superuser) || !r.u32(n) ||
        n > r.left())
        return false;
    a.groups.resize(n);
    for (auto& g : a.groups)
        if (!r.bytes(g, most_row))
            return false;
    if (!r.u32(n) || n > r.left())
        return false;
    a.gucs.resize(n);
    for (auto& [k, v] : a.gucs)
        if (!r.bytes(k, most_row) || !r.bytes(v, most_row))
            return false;
    if (!r.bytes(a.sql, most_row) || !r.u32(n) || n > r.left())
        return false;
    a.param_types.resize(n);
    a.params.resize(n);
    for (uint32_t i = 0; i < n; ++i)
    {
        bool has = false;
        std::string v;
        if (!r.u32(a.param_types[i]) || !r.flag(has) || !r.bytes(v, most_row))
            return false;
        if (has)
            a.params[i] = std::move(v);
    }
    return r.u32(a.at.catalog_page) && r.u64(a.at.commit_ts) && r.u64(a.at.lsn) && r.u64(a.version) &&
           r.u64(a.gen) && r.u32(a.top) && r.u64(a.print) && r.bytes(a.lo, most_row) && r.bytes(a.hi, most_row);
}

// The client's end of a TLS connection's pair, on the shard that took it.
struct pump_conn final : http::server_conn
{
    std::weak_ptr<client_link> front;
};

}   // namespace

namespace
{

std::string encode_made(char o, const db::database_desc& d, const std::string& from, uint32_t pid)
{
    std::vector<db::catalog_change> ch;
    db::catalog::put_database(d, ch);
    writer w(frame(static_cast<op>(o)));
    put_changes(w, ch);
    w.bytes(from);
    w.u32(pid);
    return w.take();
}

}   // namespace

std::string sql_run::encode_create(const db::database_desc& d, const std::string& from, uint32_t pid)
{
    return encode_made(op_create, d, from, pid);
}

std::string sql_run::encode_copy(const db::database_desc& d, const std::string& from, uint32_t pid)
{
    return encode_made(op_copy, d, from, pid);
}

std::string sql_run::encode_write(const std::vector<db::catalog_change>& changes)
{
    writer w(frame(op_write));
    put_changes(w, changes);
    return w.take();
}

std::string sql_run::encode_drop(const std::string& name, bool force, uint32_t pid)
{
    writer w(frame(op_drop));
    w.bytes(name);
    w.flag(force);
    w.u32(pid);
    return w.take();
}

uint32_t sql_run::owner_of(const db::database_desc& d) const
{
    // A runtime started again with fewer shards serves a database of a shard it no longer has on the one it falls to.
    return m_nshards > 1 ? d.shard % m_nshards : 0;
}

std::string sql_run::box_path(uint32_t shard) const
{
    return socketley::unix_sock::companion_path(socketley_paths::resolve().socket_path.string(),
                                                std::string(m_owner.get_name()) + ".sql" + std::to_string(shard));
}

bool sql_run::start_shards(std::string& why)
{
    if (m_nshards <= 1)
        return true;
    // A shard started again holds no session yet, whatever its predecessor left counted.
    if (auto* w = m_owner.shard_stats_table().common_word(m_shard))
        w->store(0, std::memory_order_relaxed);
    auto* mgr = m_owner.get_runtime_manager();
    if (!mgr)
    {
        why = "the shards cannot reach each other";
        return false;
    }
    m_peers = std::make_unique<socketley::ipc::channel_transport>(&mgr->requests(), std::string(m_owner.get_name()));
    m_box = std::make_unique<socketley::net::handover_box>(m_loop);
    const std::string path = box_path(m_shard);
    if (path.empty())
    {
        why = "the shards' mailbox has no path beside the daemon's socket";
        return false;
    }
    return m_box->open(path, [this](int fd, std::string backlog) { take_handed(fd, std::move(backlog)); }, why);
}

void sql_run::stop_shards()
{
    if (m_peers)
        m_peers->stop();
    if (m_box)
        m_box->close();
}

void sql_run::ask_shard(uint32_t to, std::string payload, std::function<void(db::db_error)> done)
{
    if (!m_peers)
        return done({"57P03", "shard " + std::to_string(to) + " cannot be reached"});
    m_peers->call(to, std::move(payload),
                  [alive = m_alive, to, done = std::move(done)](bool ok, std::string_view reply) {
                      if (!*alive)
                          return;
                      done(ok ? decode_error(reply, to)
                              : db::db_error{"57P03", "shard " + std::to_string(to) + " did not answer"});
                  });
}

// ── socketley_global's rows ─────────────────────────────────────────────────

void sql_run::commit_global(std::vector<db::catalog_change> changes, std::function<void(db::db_error)> done)
{
    if (!m_global || m_stopped)
        return done({"57P03", "the database system is shutting down"});
    m_global->write_catalog(std::move(changes), [this, done = std::move(done)](db::db_error e) {
        if (!e.sqlstate.empty())
            return done(e);
        open_owned();
        send_rows([done] { done({}); });
    });
}

void sql_run::send_rows(std::function<void()> done)
{
    const auto v = global_view();
    if (!sharded() || !m_peers || !v)
        return done();
    writer w(frame(op_rows));
    w.u64(v->commit_ts());
    put_changes(w, db::catalog::global_rows(*v));
    const std::string payload = w.take();
    const uint64_t all = m_nshards >= 64 ? ~uint64_t{0} : (uint64_t{1} << m_nshards) - 1;
    // Each shard has opened the databases it owns when it answers, so a CREATE DATABASE is answered after that.
    socketley::ipc::each_peer(
        *m_peers, m_shard, m_nshards, all, [&payload](uint32_t) { return payload; },
        [](uint32_t, bool, std::string_view) {}, std::move(done), m_alive);
}

void sql_run::send_node_leader(uint32_t number)
{
    if (!sharded() || !m_peers)
        return;
    writer w(frame(op_node_leader));
    w.u32(number);
    const std::string payload = w.take();
    const uint64_t all = m_nshards >= 64 ? ~uint64_t{0} : (uint64_t{1} << m_nshards) - 1;
    socketley::ipc::each_peer(
        *m_peers, m_shard, m_nshards, all, [&payload](uint32_t) { return payload; },
        [](uint32_t, bool, std::string_view) {}, [] {}, m_alive);
}

bool sql_run::take_rows(std::string_view in)
{
    reader r(in);
    uint64_t ts = 0;
    std::vector<db::catalog_change> rows;
    if (!r.u64(ts) || !get_changes(r, rows))
        return false;
    // A copy older than the one held came late, behind a newer one.
    if (m_rows && ts < m_rows_ts)
        return true;
    auto v = db::catalog::with(db::catalog_view{}, rows);
    if (!v)
        return false;
    m_rows = std::move(v);
    m_rows_ts = ts;
    open_owned();
    return true;
}

void sql_run::ask_rows()
{
    if (m_stopped || m_rows)
        return;
    const auto again = [this] { after(100, [this] { ask_rows(); }); };
    if (!m_peers)
        return again();
    m_peers->call(0, frame(op_ask), [this, alive = m_alive, again](bool ok, std::string_view reply) {
        if (!*alive || m_stopped || m_rows)
            return;
        if (!ok || reply.empty() || !take_rows(reply))
            again();
    });
}

// ── what the shards ask of each other ───────────────────────────────────────

void sql_run::answer_ticket(uint64_t ticket, std::string reply)
{
    if (ticket & node_ticket)
    {
        const auto it = m_node_calls.find(ticket);
        if (it == m_node_calls.end())
            return;
        if (m_nodes)
            m_nodes->reply(it->second.first, it->second.second, reply);
        m_node_calls.erase(it);
        return;
    }
    if (auto* mgr = m_owner.get_runtime_manager())
        mgr->requests().complete_deferred(ticket, request_status::ok, reply);
}

void sql_run::node_call(uint32_t from, uint64_t request, std::string_view payload)
{
    // Another node may run only what a participant over the nodes needs, nothing of the shards' own bookkeeping.
    reader r(payload);
    uint8_t o = 0;
    if (!r.marker(socketley::sql::shard_marker) || !r.u8(o) ||
        (o != op_part && o != op_part_end && o != op_part_outcome && o != op_part_prepared && o != op_part_hold &&
         o != op_part_unhold))
    {
        if (m_nodes)
            m_nodes->reply(from, request, {});
        return;
    }
    const uint64_t ticket = node_ticket | ++m_node_call_seq;
    m_node_calls[ticket] = {from, request};
    shard_call(ticket, payload);
}

void sql_run::shard_call(uint64_t ticket, std::string_view payload)
{
    reader r(payload);
    uint8_t o = 0;
    if (!r.marker(socketley::sql::shard_marker) || !r.u8(o))
        return answer_ticket(ticket, {});
    const auto answer = [this, ticket, alive = m_alive](db::db_error e) {
        if (*alive)
            answer_ticket(ticket, encode_error(e));
    };
    switch (o)
    {
    case op_node_leader:
    {
        uint32_t n = 0;
        if (r.u32(n) && m_nodes)
            m_nodes->set_preferred(n);
        return answer_ticket(ticket, {});
    }
    case op_rows:
        if (!take_rows(r.rest()))
            LOG_WARN(("sql " + std::string(m_owner.get_name()) + ": shard 0's rows did not decode").c_str());
        return answer_ticket(ticket, {});
    case op_ask:
    {
        // Shard 0 gives its rows once they are read; until then the asker asks again.
        const auto v = m_global && m_accepting ? global_view() : nullptr;
        if (!v)
            return answer_ticket(ticket, {});
        writer w;
        w.u64(v->commit_ts());
        put_changes(w, db::catalog::global_rows(*v));
        return answer_ticket(ticket, w.take());
    }
    case op_write:
    {
        std::vector<db::catalog_change> ch;
        if (m_shard != 0 || !get_changes(r, ch))
            return answer({"XX000", "a shard's request did not decode"});
        return commit_global(std::move(ch), answer);
    }
    case op_create:
    case op_copy:
    {
        std::vector<db::catalog_change> ch;
        std::string from;
        uint32_t pid = 0;
        if (!get_changes(r, ch) || !r.bytes(from, most_row) || !r.u32(pid) || (o == op_create && m_shard != 0))
            return answer({"XX000", "a shard's request did not decode"});
        const auto v = db::catalog::with(db::catalog_view{}, ch);
        if (!v || v->databases().size() != 1)
            return answer({"XX000", "a shard's request did not decode"});
        if (o == op_create)
            return create_database(v->databases().front(), from, pid, peer_asks(pid, answer));
        return copy_attempt(v->databases().front(), from, pid, 0, false, peer_asks(pid, answer));
    }
    case op_drop:
    {
        std::string name;
        bool force = false;
        uint32_t pid = 0;
        if (!r.bytes(name, most_row) || !r.flag(force) || !r.u32(pid))
            return answer({"XX000", "a shard's request did not decode"});
        return drop_attempt(name, force, pid, 0, peer_asks(pid, answer));
    }
    case op_cancel:
    case op_cancel_moved:
    {
        uint32_t pid = 0;
        std::string secret;
        if (r.u32(pid) && r.bytes(secret, 256) && ((pid >> 24) == m_shard || o == op_cancel_moved))
            cancel_here(pid, secret, o == op_cancel_moved);
        return answer_ticket(ticket, {});
    }
    case op_kill:
    {
        uint32_t id = 0;
        std::string user;
        bool query_only = false;
        writer w;
        w.flag(r.u32(id) && r.bytes(user, 4096) && r.flag(query_only) && kill_client(id, user, query_only));
        return answer_ticket(ticket, w.take());
    }
    case op_park:
    {
        uint32_t number = 0;
        parked_state ps;
        if (!r.u32(number) || !r.bytes(ps.key, 256) || !r.bytes(ps.startup, 1u << 24) || !r.bytes(ps.state, 1u << 24) ||
            m_parked.size() >= 1024 || m_stopped)
            return answer_ticket(ticket, {});
        ps.serial = ++m_parked_serial;
        const uint64_t serial = ps.serial;
        m_parked[number] = std::move(ps);
        after(10000, [this, number, serial] {
            if (const auto it = m_parked.find(number); it != m_parked.end() && it->second.serial == serial)
                m_parked.erase(it);
        });
        return answer_ticket(ticket, "\1");
    }
    case op_graph:
    {
        std::string name;
        uint32_t table = 0, tree = 0, ef = 0;
        db::vec::opclass c;
        std::vector<std::string> options;
        uint64_t oldest = 0;
        std::string_view q;
        if (!get_graph_ask(r, name, table, tree, c, options) || !r.view(q, most_row) || !r.u32(ef) || !r.u64(oldest) ||
            ef == 0)
            return answer_ticket(ticket, {});
        return search_graph(ticket, name, table, tree, c, options, std::string(q), ef, oldest);
    }
    case op_graph_view:
    {
        std::string name;
        uint32_t table = 0, tree = 0, to = 0;
        db::vec::opclass c;
        std::vector<std::string> options;
        if (get_graph_ask(r, name, table, tree, c, options) && r.u32(to) && to < m_nshards && to != m_shard)
            give_graph(name, table, tree, c, options, to);
        return answer_ticket(ticket, {});
    }
    case op_sha2:
    {
        std::string user, form, verifier;
        if (r.bytes(user, 4096) && r.bytes(form, 4096) && r.bytes(verifier, 256) && m_rsa)
            m_sha2[user] = {std::move(form), std::move(verifier)};
        return answer_ticket(ticket, {});
    }
    case op_pages:
    {
        std::string name;
        uint32_t to = 0;
        if (!r.bytes(name, most_row) || !r.u32(to) || to >= m_nshards)
            return answer({"XX000", "a shard's request did not decode"});
        return give_pages(name, to, ticket);
    }
    case op_warm:
    {
        std::string name;
        uint32_t n = 0;
        if (!r.bytes(name, most_row) || !r.u32(n) || n > r.left() / 4)
            return answer_ticket(ticket, {});
        std::vector<db::page_no> pages(n);
        for (auto& p : pages)
            if (!r.u32(p))
                return answer_ticket(ticket, {});
        if (const auto it = m_dbs.find(name); it != m_dbs.end())
            it->second->store().warm(pages);
        return answer_ticket(ticket, {});
    }
    case op_range:
    {
        auto a = std::make_shared<db::fragment_ask>();
        uint32_t from = 0;
        uint64_t id = 0;
        if (!get_ask(r, *a) || !r.u32(from) || !r.u64(id))
            return answer_ticket(ticket, {});
        return run_range(std::move(a), from, id, ticket);
    }
    case op_part:
    {
        std::string name, user, sql, copy;
        uint64_t key = 0;
        bool fresh = false;
        if (!r.bytes(name, most_row) || !r.u64(key) || !r.bytes(user, 4096) || !r.bytes(sql, most_range) ||
            !r.bytes(copy, most_range) || !r.flag(fresh))
            return answer({"XX000", "a shard's request did not decode"});
        return part_route(std::move(name), key, std::move(user), std::move(sql), std::move(copy), fresh,
                          (ticket & node_ticket) != 0, 0, [this, ticket, alive = m_alive](std::string reply) {
                              if (*alive)
                                  answer_ticket(ticket, std::move(reply));
                          });
    }
    case op_part_fresh:
    {
        std::string name;
        if (!r.bytes(name, most_row))
            return answer_ticket(ticket, {});
        return part_fresh(name, [this, ticket, alive = m_alive](bool ok) {
            if (*alive)
                answer_ticket(ticket, ok ? "1" : "0");
        });
    }
    case op_part_hold:
    case op_part_unhold:
    {
        std::string name;
        uint64_t id = 0;
        if (!r.bytes(name, most_row) || !r.u64(id))
            return answer_ticket(ticket, {});
        // The hold is the database's owner's, whose shared pages its commits wait on.
        const auto g = global_view();
        const db::database_desc* d = g ? g->database(name) : nullptr;
        if (d && owner_of(*d) != m_shard && m_peers)
            return m_peers->call(owner_of(*d), std::string(payload), [this, ticket, alive = m_alive](bool ok, std::string_view in) {
                if (*alive)
                    answer_ticket(ticket, ok ? std::string(in) : std::string());
            });
        if (o == op_part_unhold)
        {
            part_unhold_here(id);
            return answer_ticket(ticket, {});
        }
        return part_hold_here(std::move(name), id, 0, [this, ticket, alive = m_alive](std::string reply) {
            if (*alive)
                answer_ticket(ticket, std::move(reply));
        });
    }
    case op_part_outcome:
    {
        std::string name, gid;
        if (!r.bytes(name, most_row) || !r.bytes(gid, 4096))
            return answer_ticket(ticket, {});
        return part_outcome_here(name, gid, [this, ticket, alive = m_alive](int o) {
            if (*alive)
                answer_ticket(ticket, std::string(1, static_cast<char>('1' + o)));
        });
    }
    case op_part_prepared:
    {
        std::string name, gid;
        uint8_t from_node = 0;
        if (!r.bytes(name, most_row) || !r.bytes(gid, 4096) || (r.left() && !r.u8(from_node)))
            return answer_ticket(ticket, {});
        return part_prepared_at(name, gid, (ticket & node_ticket) != 0 || from_node, [this, ticket, alive = m_alive](int o) {
            if (*alive)
                answer_ticket(ticket, std::string(1, static_cast<char>('1' + o)));
        });
    }
    case op_part_end:
    {
        uint64_t key = 0;
        if (r.u64(key))
            part_end_here(key);
        return answer_ticket(ticket, {});
    }
    case op_range_cancel:
    {
        uint32_t from = 0;
        uint64_t id = 0;
        if (r.u32(from) && r.u64(id))
            if (const auto it = m_ranges.find({from, id}); it != m_ranges.end())
                it->second.second->cancel();
        return answer_ticket(ticket, {});
    }
    case op_unmirror:
    {
        std::string name;
        bool force = false;
        if (!r.bytes(name, most_row) || !r.flag(force))
            return answer_ticket(ticket, {});
        bool asker = false;
        const auto users = m_dbs.count(name) ? std::vector<client_link*>{} : sessions_on(name, 0, asker);
        if (force)
            for (client_link* c : users)
                if (c->s || c->my)
                    c->terminate(refusal("57P01", "terminating connection due to administrator command"));
        if (users.empty())
        {
            m_mirrors.erase(name);
            m_mirror_asked.erase(name);
        }
        writer w;
        w.u32(static_cast<uint32_t>(users.size()));
        return answer_ticket(ticket, w.take());
    }
    default:
        return answer_ticket(ticket, {});
    }
}

void sql_run::cancel_here(uint32_t pid, std::string_view sec, bool here_only)
{
    // A key names its shard in its top byte: one of another shard's sessions is cancelled there.
    if (sharded() && !here_only && (pid >> 24) != m_shard)
    {
        if (!m_peers)
            return;
        writer w(frame(op_cancel));
        w.u32(pid);
        w.bytes(sec);
        m_peers->call(pid >> 24, w.take(), [](bool, std::string_view) {});
        return;
    }
    // A key is whole only at the length its session handed out, so a 3.2 session's is never guessed in four bytes.
    const auto it = m_clients.find(pid);
    if (it == m_clients.end() && sharded() && !here_only && m_peers)
    {
        // Moved to its database's owner, which keeps its number: every other shard is asked.
        writer w(frame(op_cancel_moved));
        w.u32(pid);
        w.bytes(sec);
        const std::string payload = w.take();
        for (uint32_t s = 0; s < m_nshards; ++s)
            if (s != m_shard)
                m_peers->call(s, payload, [](bool, std::string_view) {});
        return;
    }
    if (it == m_clients.end() || !it->second->signed_in_ok || !it->second->s)
        return;
    const std::string& want = it->second->key_secret;
    if (sec.size() != it->second->s->key_bytes(want.size()) ||
        !socketley::crypto::secure_equal(want.data(), sec.data(), sec.size()))
        return;
    it->second->s->cancel();
}

void sql_run::kill_anywhere(uint32_t id, std::string_view user, bool query_only, std::function<void(bool found)> done)
{
    // A MySQL connection is on the shard that took it, or moved to the owner of database postgres: asked of all.
    if (kill_client(id, user, query_only))
        return done(true);
    if (!sharded() || !m_peers || m_clients.contains(id))
        return done(false);
    writer w(frame(op_kill));
    w.u32(id);
    w.bytes(user);
    w.flag(query_only);
    const std::string payload = w.take();
    auto found = std::make_shared<bool>(false);
    const uint64_t all = m_nshards >= 64 ? ~uint64_t{0} : (uint64_t{1} << m_nshards) - 1;
    socketley::ipc::each_peer(
        *m_peers, m_shard, m_nshards, all, [&payload](uint32_t) { return payload; },
        [found](uint32_t, bool ok, std::string_view reply) {
            reader r(reply);
            bool f = false;
            if (ok && r.flag(f) && f)
                *found = true;
        },
        [found, done = std::move(done)] { done(*found); }, m_alive);
}

void sql_run::share_sha2(std::string_view user, std::string_view form, std::string_view verifier)
{
    if (!sharded() || !m_peers)
        return;
    writer w(frame(op_sha2));
    w.bytes(user);
    w.bytes(form);
    w.bytes(verifier);
    const std::string payload = w.take();
    for (uint32_t s = 0; s < m_nshards; ++s)
        if (s != m_shard)
            m_peers->call(s, payload, [](bool, std::string_view) {});
}

// ── connections handed to the database's shard ──────────────────────────────

bool sql_run::hand(const std::shared_ptr<client_link>& c)
{
    const uint32_t to = static_cast<uint32_t>(c->hand_to);
    if (!m_box)
        return false;
    // A moving client pipelines on: what a read the ring still holds brings goes with the descriptor, not lost here.
    if (c->moving && m_front.stop_reading(c))
        return true;
    const bool tls = (c->ssl && c->handshaken) || (c->moving && c->relayed_tls);
    writer w(c->moving ? moved_marker : c->balanced ? balanced_marker : handed_marker);
    w.flag(tls);
    w.bytes(std::string_view(reinterpret_cast<const char*>(&c->peer), sizeof c->peer));
    w.bytes(tls ? c->certificate_user() : std::string());
    w.bytes(tls ? c->channel_binding() : std::string_view{});
    w.bytes(tls ? c->alpn() : std::string_view{});
    std::string startup;
    if (c->moving)
    {
        startup = c->s ? c->s->startup_raw() : c->my_moved;
        w.bytes(c->user);
        w.bytes(c->exec ? c->exec->who().database : c->database);
        w.bytes(c->parked ? std::string_view{} : std::string_view(startup));
        w.u32(c->number);
        w.bytes(c->key_secret);
        w.bytes(c->sign_in_method);
        w.flag(c->parked);
    }
    std::string backlog = w.take();
    backlog.append(c->moving && !c->parked ? std::string_view(c->move_state) : std::string_view{});
    backlog.append(c->in.view());
    if (backlog.size() > socketley::net::handover_box::max_backlog)
    {
        // A session with many prepared statements, or a long pipeline read: its state and what it read go to the
        // owner over the shards' link first, ahead of the descriptor (nothing more is read here meanwhile).
        if (!c->moving || c->parked || c->parking || !m_peers)
            return false;
        c->parking = true;
        writer p(frame(op_park));
        p.u32(c->number);
        p.bytes(c->key_secret);
        p.bytes(startup);
        p.bytes(c->move_state + std::string(c->in.view()));
        c->in.consume(c->in.size());
        m_peers->call(to, p.take(), [this, alive = m_alive, wc = std::weak_ptr<client_link>(c)](bool ok, std::string_view reply) {
            const auto l = wc.lock();
            if (!*alive || !l || l->dead)
                return;
            l->parking = false;
            l->parked = ok && reply == "\1";
            if (!l->parked || !hand(l))
                move_failed(*l);
        });
        return true;
    }
    // With both keys in the kernel the socket carries plaintext, and the connection is one handed in to this shard.
    bool kernel = false;
    if (tls && !c->ssl)
        kernel = true;   // handed in so: the socket carries plaintext already
    else if (tls && !c->in_held)
    {
        // What the handshake left to send (its tickets) still going: the handover waits for it rather than relaying.
        if (c->unsent() != 0 || c->wr_pending)
        {
            c->hand_waits = true;
            m_front.flush(c);
            return true;
        }
        std::string user = c->certificate_user(), alpn(c->alpn());
        const std::string binding(c->channel_binding());
        if (m_front.kernel_tls_both(c))
        {
            kernel = true;
            c->relayed_tls = true;
            c->relayed_user = std::move(user);
            c->relayed_alpn = std::move(alpn);
            c->binding = binding;
        }
        else if (c->dead)
            return true;
    }
    if (!tls || kernel)
    {
        // A moved session's earlier answers go out first.
        if (c->moving && (c->unsent() != 0 || c->wr_pending))
        {
            c->hand_waits = true;
            m_front.flush(c);
            return true;
        }
        // The descriptor itself: nothing of this shard stands between the client and its database.
        if (c->unsent() != 0 || c->in_held)
            return false;
        if (int room = -1; !m_box->give(box_path(to), c->fd, backlog, c->moving ? &room : nullptr))
            return room >= 0 && wait_for_room(c, room);
        m_c.moved_out += c->moving;
        ++(c->balanced ? m_c.balanced_out : m_c.handed_out);
        m_c.handed_tls += kernel;
        m_front.give_away(c);
        return true;
    }
    // Without kernel TLS it stays here, where its keys are: the database's shard gets one end of a pair, and this one
    // pumps the other.
    int sv[2];
    if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sv) != 0)
        return false;
    int room = -1;
    const bool given = m_box->give(box_path(to), sv[0], backlog, c->moving ? &room : nullptr);
    ::close(sv[0]);
    if (!given)
    {
        ::close(sv[1]);
        return room >= 0 && wait_for_room(c, room);
    }
    if (!m_pumps)
        m_pumps = std::make_unique<http::conn_server>(m_loop, this, m_owner, m_pump_hooks,
                                                      m_owner.get_max_connections() ? m_owner.get_max_connections()
                                                                                    : 100000);
    const bool moved = c->moving;
    c->in.clear();
    c->s.reset();
    c->my.reset();
    c->exec = nullptr;
    c->moving = false;
    c->on_mirror = false;
    c->hand_to = -2;
    c->relaying = true;
    ++m_c.relayed;
    m_binding = c.get();
    m_pumps->adopt(sv[1], {});
    m_binding = nullptr;
    // The database's shard has the client's bytes and this one no pair to answer by: the connection cannot go on.
    if (c->pump.expired())
        end_client(*c);
    // A move stopped its reads, and none is armed until it is resumed: what its client sends next goes to the owner.
    else if (moved)
    {
        c->waiting = true;
        m_resume.push_back(c);
    }
    return true;
}

void sql_run::take_handed(int fd, std::string backlog)
{
    if (std::string_view(backlog).starts_with(pages_marker))
        return open_mirror(fd, std::string_view(backlog).substr(pages_marker.size()));
    if (std::string_view(backlog).starts_with(graph_marker))
        return open_graph(fd, std::string_view(backlog).substr(graph_marker.size()));
    // A connection another shard hands in before this one's databases are open waits for them, as its backlog does.
    if (!m_accepting && !m_stopped && m_early_handed.size() < 1024)
    {
        m_early_handed.emplace_back(fd, std::move(backlog));
        return;
    }
    reader r(backlog);
    handed_meta m;
    std::string peer;
    m.resumed = std::string_view(backlog).starts_with(moved_marker);
    m.balanced = std::string_view(backlog).starts_with(balanced_marker);
    std::string database;
    bool parked = false;
    if (!r.marker(m.resumed ? moved_marker : m.balanced ? balanced_marker : handed_marker) || !r.flag(m.tls) ||
        !r.bytes(peer, sizeof m.peer) || peer.size() != sizeof m.peer || !r.bytes(m.user, 4096) ||
        !r.bytes(m.binding, 256) || !r.bytes(m.alpn, 256) ||
        (m.resumed && (!r.bytes(m.as_user, 4096) || !r.bytes(database, 4096) || !r.bytes(m.startup, 1u << 20) ||
                       !r.u32(m.number) || !r.bytes(m.key, 256) || !r.bytes(m.method, 64) || !r.flag(parked))) ||
        m_stopped)
    {
        ::close(fd);
        if (m.balanced)
            placed_add(m_shard, -1);
        return;
    }
    // A state sent ahead is joined to what came with the descriptor, once its key says it is this session's.
    std::string joined;
    std::string_view rest = r.rest();
    if (parked)
    {
        const auto it = m_parked.find(m.number);
        if (it == m_parked.end() || it->second.key.size() != m.key.size() ||
            !socketley::crypto::secure_equal(it->second.key.data(), m.key.data(), m.key.size()))
        {
            ::close(fd);
            return;
        }
        m.startup = std::move(it->second.startup);
        joined = std::move(it->second.state);
        m_parked.erase(it);
        joined.append(rest);
        rest = joined;
    }
    if (m.resumed)
    {
        reader s(rest);
        if (!s.u64(m.silent) || !s.u64(m.version) || !s.u32(m.at.catalog_page) || !s.u64(m.at.commit_ts) ||
            !s.u64(m.at.lsn) || !s.u64(m.gen) || m.silent > s.left())
        {
            ::close(fd);
            return;
        }
        rest = s.rest();
    }
    std::memcpy(&m.peer, peer.data(), sizeof m.peer);
    m_incoming = &m;
    m_front.adopt(fd, rest);
    m_incoming = nullptr;
    // Refused before it was a session here: the giver's count of it is given back.
    if (m.balanced && !m.taken)
        placed_add(m_shard, -1);
}

void sql_run::placed_add(uint32_t shard, int64_t n)
{
    if (auto* w = m_owner.shard_stats_table().common_word(shard))
        w->fetch_add(static_cast<uint64_t>(n), std::memory_order_relaxed);
}

int64_t sql_run::placed_at(uint32_t shard) const
{
    // A shard restarted under a giver's count may go below zero for a moment.
    return std::max<int64_t>(0, static_cast<int64_t>(m_owner.shard_stats_table().common_at(shard)));
}

bool sql_run::balance(const std::shared_ptr<client_link>& c)
{
    if (!sharded() || !m_box || !m_owner.shard_stats_table().writable())
        return false;
    const auto& t = m_owner.shard_stats_table();
    const int64_t own = placed_at(m_shard);   // this one counted already
    uint32_t to = m_shard;
    int64_t least = own;
    for (uint32_t s = 0; s < m_nshards; ++s)
        if (s != m_shard && t.live_at(s))
            if (const int64_t n = placed_at(s); n < least)
            {
                least = n;
                to = s;
            }
    // Moved only where both end closer than they were: one apart is as even as they get.
    if (own <= least + 1)
        return false;
    placed_add(m_shard, -1);
    placed_add(to, 1);
    c->placed = false;
    c->balanced = true;
    c->hand_to = static_cast<int>(to);
    if (hand(c))
        return true;
    placed_add(to, -1);
    placed_add(m_shard, 1);
    c->placed = true;
    c->balanced = false;
    c->hand_to = -1;
    return false;
}

// ── reading on every shard (plan 13.x) ──────────────────────────────────────

void sql_run::ask_mirror(const db::database_desc& d)
{
    if (!m_peers || m_stopped || !m_mirror_asked.insert(d.name).second)
        return;
    writer w(frame(op_pages));
    w.bytes(d.name);
    w.u32(m_shard);
    m_peers->call(owner_of(d), w.take(), [this, alive = m_alive, name = d.name](bool ok, std::string_view reply) {
        if (!*alive || m_stopped)
            return;
        // Refused or unanswered: asked again by the next connection after a second.
        if (!ok || decode_error(reply, 0).sqlstate.size())
            after(1000, [this, name] { m_mirror_asked.erase(name); });
    });
}

bool sql_run::mirror_coming(std::string_view name) const
{
    if (!m_mirror_asked.count(name))
        return false;
    const auto it = m_mirrors.find(name);
    return it == m_mirrors.end() || !it->second->ready();
}

void sql_run::wait_mirror(const std::string& name, const std::shared_ptr<client_link>& c)
{
    c->waiting = true;
    m_mirror_waiters[name].push_back(c);
    after(mirror_wait_ms, [this, name] { mirror_settled(name); });
}

void sql_run::mirror_settled(const std::string& name)
{
    const auto it = m_mirror_waiters.find(name);
    if (it == m_mirror_waiters.end())
        return;
    const auto waiters = std::move(it->second);
    m_mirror_waiters.erase(it);
    // The startup packet is still unread in each: a new session reads it, which stays on the mirror if it is ready.
    for (const auto& w : waiters)
        if (const auto c = w.lock(); c && !c->dead && c->waiting && c->hand_to >= 0)
            start_again(c);
}

void sql_run::hand_later(const std::shared_ptr<client_link>& c)
{
    c->waiting = true;
    after(20, [this, w = std::weak_ptr<client_link>(c)] {
        // The startup packet is still unread: a new session reads it and asks for the handover again.
        if (const auto l = w.lock(); l && !l->dead && l->waiting && l->hand_to >= 0)
            start_again(l);
    });
}

void sql_run::start_again(const std::shared_ptr<client_link>& c)
{
    c->hand_to = -1;
    if (m_owner.get_protocol() == sql_instance::protocol::mysql)
    {
        c->waiting = false;
        return start_mysql(c);
    }
    c->s = std::make_unique<pg::server_session>(*c);
    m_front.resume(c);
}

void sql_run::start_mysql(const std::shared_ptr<client_link>& l, const std::string* moved)
{
    l->my = std::make_unique<my::server_session>(*l);
    if (moved)
    {
        // Signed in as on the shard it came from: the command that moved it is the first it reads here.
        l->resumed = true;
        return l->my->resume(*moved);
    }
    // MySQL's server speaks first: before its greeting the connection goes to the owner of database postgres, where
    // every MySQL schema is, unless a mirror of it reads here.
    if (l->hand_to == -1 && l->hand_over("postgres"))
    {
        if (!l->mirror_waited && mirror_coming(l->hand_db))
        {
            l->mirror_waited = true;
            l->my.reset();
            return wait_mirror(l->hand_db, l);
        }
        if (hand(l))
            return;
        if (++l->hand_tries < 50)
        {
            l->my.reset();
            return hand_later(l);
        }
        l->hand_to = -2;
    }
    l->my->start();
}

void sql_run::give_pages(const std::string& name, uint32_t to, uint64_t ticket)
{
    const auto it = m_dbs.find(name);
    if (it == m_dbs.end() || !m_box)
        return answer_ticket(ticket, encode_error({"3D000", "database \"" + name + "\" is not served here"}));
    std::weak_ptr<db::db_engine> we = it->second;
    it->second->when_ready([this, alive = m_alive, we, name, to, ticket] {
        if (!*alive)
            return;
        auto e = we.lock();
        const db::disk_store* st = e ? e->store_if() : nullptr;
        const auto g = global_view();
        const db::database_desc* d = g ? g->database(name) : nullptr;
        if (!st || !st->shared() || !d || !e->ready())
            return answer_ticket(ticket, encode_error({"55000", "database \"" + name + "\" has no shared pages"}));
        writer w(pages_marker);
        w.u32(d->id);
        w.bytes(name);
        if (!m_box->give(box_path(to), st->shared()->fd(), w.take()))
            return answer_ticket(ticket, encode_error({"57P03", "shard " + std::to_string(to) + " could not be reached"}));
        answer_ticket(ticket, encode_error({}));
    });
}

void sql_run::open_mirror(int fd, std::string_view rest)
{
    reader r(rest);
    uint32_t id = 0;
    std::string name;
    const auto g = global_view();
    const db::database_desc* d = g && r.u32(id) && r.bytes(name, most_row) ? g->database(name) : nullptr;
    if (m_stopped || !d || d->id != id || m_mirrors.count(name) || m_dbs.count(name))
    {
        ::close(fd);
        return;
    }
    db::engine_options o = m_eo;
    o.dir = m_eo.dir + "/db/" + std::to_string(id);
    o.mirror_pages = fd;
    o.shard = m_shard;
    o.owner_graphs = std::make_shared<graphs_at_owner>(*this, name, m_alive);
    auto e = std::make_shared<db::db_engine>();
    std::string why;
    if (!open_engine(*e, o, why))
    {
        LOG_WARN(("sql " + std::string(m_owner.get_name()) + ": database " + name + " is not read on shard " +
                  std::to_string(m_shard) + ": " + why).c_str());
        e->close();
        mirror_settled(name);
        return;
    }
    const int owner = e->store().open_owner();
    if (owner < 0)
    {
        e->close();
        mirror_settled(name);
        return;
    }
    const bool watched = m_fio.poll(owner, POLLIN, [this, alive = m_alive, name, owner,
                                                    we = std::weak_ptr<db::db_engine>(e)](int64_t) {
        ::close(owner);
        if (*alive)
            mirror_owner_ended(name, we.lock());
    });
    if (!watched)
    {
        ::close(owner);
        e->close();
        mirror_settled(name);
        return;
    }
    m_mirrors[name] = e;
    e->when_ready([this, alive = m_alive, name] {
        if (*alive)
            mirror_settled(name);
    });
}

void sql_run::mirror_owner_ended(const std::string& name, const std::shared_ptr<db::db_engine>& e)
{
    const auto it = m_mirrors.find(name);
    if (!e || it == m_mirrors.end() || it->second != e)
        return;
    LOG_WARN(("the shard that writes database " + name + " ended, so its readers here end and the next ones read its "
              "new pages").c_str());
    // Postgres ends every session when a backend crashes; these could only go on reading the state before it.
    bool asker = false;
    for (client_link* c : sessions_on(name, 0, asker))
        if (c->s || c->my)
            c->terminate(refusal("57P02", "terminating connection because the shard that writes database \"" + name +
                                              "\" ended"));
    m_mirrors.erase(it);
    m_mirror_asked.erase(name);
}

void sql_run::search_at_owner(const std::string& db, db::tree_id table, db::tree_id tree, db::vec::opclass c,
                              const std::vector<std::string>& options, std::string_view q, size_t ef, uint64_t oldest,
                              std::shared_ptr<db::vec::remote_graphs::found> out, std::function<void()> done)
{
    const auto mit = m_mirrors.find(db);
    std::shared_ptr<db::vec::hnsw_graph> v = mit != m_mirrors.end() ? mit->second->vectors().view(tree) : nullptr;
    if (!v)
    {
        ask_graph(db, table, tree, c, options);
        return search_remote(db, table, tree, c, options, q, ef, oldest, std::move(out), std::move(done));
    }
    // The owner's graph mapped here, searched on this shard's helper threads without asking the owner.
    struct walk
    {
        std::string q;
        db::vec::hnsw_registry::neighbours near;
        bool ok{false};
    };
    auto w = std::make_shared<walk>();
    if (!v->prepare(q, w->q) || !v->fits(w->q))
    {
        out->exact = true;
        return done();
    }
    m_search.submit(
        m_search.next_lane(), [v, w, ef, oldest] { w->ok = v->search_view(w->q, ef, oldest, w->near); },
        [this, alive = m_alive, v, w, out, done = std::move(done), db, table, tree, c, options, q = std::string(q), ef,
         oldest]() mutable {
            if (!*alive)
                return;
            if (!w->ok)
                return search_remote(db, table, tree, c, options, q, ef, oldest, std::move(out), std::move(done));
            ++m_c.graph_views;
            size_t bytes = 0;
            for (const auto& [d, node] : w->near)
                bytes += v->key(node).size();
            out->bytes.reserve(bytes);
            for (const auto& [d, node] : w->near)
                out->bytes.append(v->key(node));
            out->keys.resize(w->near.size());
            size_t at = 0;
            for (size_t i = 0; i < w->near.size(); ++i)
            {
                const size_t len = v->key(w->near[i].second).size();
                out->keys[i] = std::string_view(out->bytes).substr(at, len);
                at += len;
            }
            done();
        });
}

void sql_run::ask_graph(const std::string& db, db::tree_id table, db::tree_id tree, db::vec::opclass c,
                        const std::vector<std::string>& options)
{
    const auto g = global_view();
    const db::database_desc* d = g ? g->database(db) : nullptr;
    // At most one ask a second per index: the owner gives the memfd once its graph is ready.
    const uint64_t now = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                                   std::chrono::steady_clock::now().time_since_epoch())
                                                   .count());
    uint64_t& last = m_graph_asked[db + '\0' + std::to_string(tree)];
    if (!m_peers || !d || now - last < 1000)
        return;
    last = now;
    writer w(frame(op_graph_view));
    put_graph_ask(w, db, table, tree, c, options);
    w.u32(m_shard);
    m_peers->call(owner_of(*d), w.take(), [](bool, std::string_view) {});
}

void sql_run::give_graph(const std::string& db, db::tree_id table, db::tree_id tree, db::vec::opclass c,
                         const std::vector<std::string>& options, uint32_t to)
{
    const auto it = m_dbs.find(db);
    std::shared_ptr<db::db_engine> e = it == m_dbs.end() ? nullptr : it->second;
    if (!e || !m_box || !hnsw_index_of(*e, table, tree))
        return;
    std::shared_ptr<db::vec::hnsw_graph> g = e->vectors().ensure(tree, c, options);
    const auto give = [this, alive = m_alive, g, db, tree, to] {
        // A graph of a transaction's CREATE INDEX is the committed one only once that commit published it.
        if (!*alive || g->st != db::vec::hnsw_graph::state::ready || !g->usable() || g->built_by || !g->current())
            return;
        writer w(graph_marker);
        w.bytes(db);
        w.u32(tree);
        if (!m_box->give(box_path(to), g->fd(), w.take())) {}
    };
    if (g->st == db::vec::hnsw_graph::state::building)
        return g->waiters.push_back(give);
    give();
}

void sql_run::open_graph(int fd, std::string_view rest)
{
    reader r(rest);
    std::string db;
    uint32_t tree = 0;
    const auto it = r.bytes(db, most_row) && r.u32(tree) ? m_mirrors.find(db) : m_mirrors.end();
    if (it == m_mirrors.end() || !it->second->ready())
    {
        ::close(fd);
        return;
    }
    if (!it->second->vectors().attach_view(tree, fd))
        LOG_WARN(("sql " + std::string(m_owner.get_name()) + ": an hnsw graph of " + db + " did not map on shard " +
                  std::to_string(m_shard)).c_str());
}

void sql_run::search_remote(const std::string& db, db::tree_id table, db::tree_id tree, db::vec::opclass c,
                            const std::vector<std::string>& options, std::string_view q, size_t ef, uint64_t oldest,
                            std::shared_ptr<db::vec::remote_graphs::found> out, std::function<void()> done)
{
    const auto g = global_view();
    const db::database_desc* d = g ? g->database(db) : nullptr;
    if (!m_peers || !d)
    {
        out->exact = true;
        return done();
    }
    ++m_c.graph_asks;
    writer w(frame(op_graph));
    w.reserve(64 + db.size() + q.size());
    put_graph_ask(w, db, table, tree, c, options);
    w.bytes(q);
    w.u32(static_cast<uint32_t>(std::min<size_t>(ef, UINT32_MAX)));
    w.u64(oldest);
    m_peers->call(owner_of(*d), w.take(),
                  [alive = m_alive, out = std::move(out), done = std::move(done)](bool ok, std::string_view reply) {
                      if (!*alive)
                          return;
                      reader r(reply);
                      uint32_t n = 0;
                      out->exact = !ok || !r.u32(n) || n > r.left() / 4;
                      if (!out->exact)
                      {
                          out->bytes.assign(r.rest());
                          reader k(out->bytes);
                          out->keys.resize(n);
                          for (std::string_view& v : out->keys)
                              if (!k.view(v, most_row))
                              {
                                  out->keys.clear();
                                  out->exact = true;
                                  break;
                              }
                      }
                      done();
                  });
}

void sql_run::search_graph(uint64_t ticket, const std::string& db, db::tree_id table, db::tree_id tree,
                           db::vec::opclass c, const std::vector<std::string>& options, std::string q, size_t ef,
                           uint64_t oldest)
{
    const auto it = m_dbs.find(db);
    std::shared_ptr<db::db_engine> e = it == m_dbs.end() ? nullptr : it->second;
    // Only a graph of an hnsw index of that table: a tree the mirror names from an older catalog is read exactly.
    if (!e || !hnsw_index_of(*e, table, tree))
        return answer_ticket(ticket, {});
    std::shared_ptr<db::vec::hnsw_graph> g = e->vectors().ensure(tree, c, options);
    const auto run = [this, alive = m_alive, ticket, e, g, q = std::move(q), ef, oldest] {
        if (!*alive)
            return;
        std::string qp;
        if (g->st != db::vec::hnsw_graph::state::ready || !g->usable() || !g->prepare(q, qp) || !g->fits(qp))
            return answer_ticket(ticket, {});
        auto got = std::make_shared<db::vec::hnsw_registry::neighbours>();
        e->vectors().search(g, std::move(qp), ef, oldest, got, [this, alive, ticket, e, g, got] {
            if (!*alive)
                return;
            size_t bytes = 4;
            for (const auto& [d, node] : *got)
                bytes += 4 + g->key(node).size();
            writer w;
            w.reserve(bytes);
            w.u32(static_cast<uint32_t>(got->size()));
            for (const auto& [d, node] : *got)
                w.bytes(g->key(node));
            answer_ticket(ticket, w.take());
        });
    };
    if (g->st == db::vec::hnsw_graph::state::building)
        return g->waiters.push_back(run);
    run();
}

// ── a query's split over the shards (plan 13.x) ─────────────────────────────

std::vector<uint32_t> sql_run::far_shards(const std::string& database) const
{
    std::vector<uint32_t> out;
    const auto g = sharded() && m_peers && !m_stopped ? global_view() : nullptr;
    const db::database_desc* d = g ? g->database(database) : nullptr;
    if (!d)
        return out;
    const uint32_t owner = owner_of(*d);
    for (uint32_t s = 0; s < m_nshards; ++s)
        if (s != m_shard && s != owner)
            out.push_back(s);
    return out;
}

uint32_t sql_run::split_shards(const std::string& database) const
{
    return static_cast<uint32_t>(far_shards(database).size());
}

uint64_t sql_run::split_range(const db::fragment_ask& a, uint32_t nth, std::function<void(bool, std::string)> done)
{
    const std::vector<uint32_t> to = far_shards(a.database);
    if (to.empty())
    {
        done(false, "no other shard reads the database");
        return 0;
    }
    const uint32_t s = to[nth % to.size()];
    const uint64_t id = ++m_split_seq;
    writer w(frame(op_range));
    put_ask(w, a);
    w.u32(m_shard);
    w.u64(id);
    m_split_open[id] = s;
    m_peers->call(s, w.take(), [this, alive = m_alive, id, done = std::move(done)](bool ok, std::string_view reply) {
        if (!*alive)
            return;
        m_split_open.erase(id);
        reader r(reply);
        bool ran = false;
        std::string rows;
        if (!ok || !r.flag(ran) || !r.bytes(rows, most_range))
            return done(false, ok ? "the shard's answer did not decode" : "the shard did not answer");
        done(ran, std::move(rows));
    });
    return id;
}

void sql_run::split_cancel(uint64_t id)
{
    const auto it = m_split_open.find(id);
    if (it == m_split_open.end() || !m_peers)
        return;
    writer w(frame(op_range_cancel));
    w.u32(m_shard);
    w.u64(id);
    m_peers->call(it->second, w.take(), [](bool, std::string_view) {});
    m_split_open.erase(it);
}

void sql_run::run_range(std::shared_ptr<db::fragment_ask> a, uint32_t from, uint64_t id, uint64_t ticket)
{
    // Read where the database is mirrored and its pages are ready; elsewhere the asking shard runs the range itself.
    const auto it = m_mirrors.find(a->database);
    if (m_stopped || it == m_mirrors.end() || !it->second->ready())
    {
        if (const auto g = m_stopped ? nullptr : global_view())
            if (const db::database_desc* d = g->database(a->database); d && owner_of(*d) != m_shard)
                ask_mirror(*d);
        writer w;
        w.flag(false);
        w.bytes(m_stopped ? "the shard stops" : it == m_mirrors.end() ? "the shard reads no mirror of the database yet"
                                                                       : "the shard's mirror of the database is not ready yet");
        return answer_ticket(ticket, w.take());
    }
    auto s = std::make_shared<db::db_session>(*it->second, a->user, a->database, a->superuser);
    s->set_cluster(this);
    m_ranges[{from, id}] = {it->second, s};
    s->fragment(*a, [this, alive = m_alive, from, id, ticket](db::db_error e, std::string rows) {
        if (!*alive)
            return;
        writer w;
        const bool ran = e.sqlstate.empty() && rows.size() <= most_range;
        w.flag(ran);
        w.bytes(ran ? rows : e.sqlstate.empty() ? std::string("its rows are past a range's bound") : e.message);
        answer_ticket(ticket, w.take());
        // The session goes on a later turn, not inside its own call.
        after(0, [this, from, id] { m_ranges.erase({from, id}); });
    });
}

void sql_run::send_warm()
{
    if (!m_peers)
        return;
    const auto g = global_view();
    for (auto& [name, e] : m_mirrors)
    {
        const std::vector<db::page_no> pages = e->store().take_warm();
        const db::database_desc* d = g ? g->database(name) : nullptr;
        if (pages.empty() || !d)
            continue;
        writer w(frame(op_warm));
        w.bytes(name);
        w.u32(static_cast<uint32_t>(pages.size()));
        for (const db::page_no p : pages)
            w.u32(p);
        m_peers->call(owner_of(*d), w.take(), [](bool, std::string_view) {});
    }
}

void sql_run::move(const std::shared_ptr<client_link>& c)
{
    if (c->dead)
        return;
    // Nothing more is read until the owner has the connection.
    c->waiting = true;
    if (!hand(c))
        move_failed(*c);
}

bool sql_run::wait_for_room(const std::shared_ptr<client_link>& c, int room)
{
    // A move that found the owner's mailbox full (64 sessions moving at once) hands over once it has room.
    return m_fio.poll(room, POLLOUT, [this, alive = m_alive, wc = std::weak_ptr<client_link>(c)](int64_t res) {
        const auto l = wc.lock();
        if (!*alive || !l || l->dead || !l->moving)
            return;
        if (res < 0 || !hand(l))
            move_failed(*l);
    });
}

void sql_run::move_failed(client_link& c)
{
    // The client's pipeline was not answered here, and cannot be: its connection ends with the reason.
    ++m_c.move_refused;
    c.moving = false;
    c.muted = false;
    c.on_mirror = false;
    c.held.clear();
    if ((c.s || c.my) && !c.dead)
        c.terminate(refusal("57P03", "database \"" + c.database + "\" is written on another shard, which could not "
                                     "take this connection"));
    else
        end_client(c);
}

std::function<void(db::db_error)> sql_run::peer_asks(uint32_t pid, std::function<void(db::db_error)> answer)
{
    m_peer_askers.insert(pid);
    return [this, alive = m_alive, pid, answer = std::move(answer)](db::db_error e) {
        if (*alive)
            m_peer_askers.erase(m_peer_askers.find(pid));
        answer(std::move(e));
    };
}

void sql_run::unmirror_peers(const std::string& name, bool force, std::function<void(size_t)> done)
{
    if (!sharded() || !m_peers)
        return done(0);
    writer w(frame(op_unmirror));
    w.bytes(name);
    w.flag(force);
    const std::string payload = w.take();
    auto left = std::make_shared<size_t>(0);
    const uint64_t all = m_nshards >= 64 ? ~uint64_t{0} : (uint64_t{1} << m_nshards) - 1;
    socketley::ipc::each_peer(
        *m_peers, m_shard, m_nshards, all, [&payload](uint32_t) { return payload; },
        [left](uint32_t, bool ok, std::string_view reply) {
            reader r(reply);
            uint32_t n = 0;
            if (ok && r.u32(n))
                *left += n;
        },
        [left, done = std::move(done)] { done(*left); }, m_alive);
}

void sql_run::relay(client_link& c)
{
    auto p = c.pump.lock();
    if (!p || p->dead)
    {
        c.in.clear();
        return;
    }
    if (!c.in.empty())
    {
        p->out.append(c.in.view());
        c.in.clear();
        m_pumps->flush(p);
    }
    if (p->unsent() > relay_window)
        c.waiting = true;
}

void sql_run::front_hooks::reads_stopped(const std::shared_ptr<http::server_conn>& c)
{
    auto* l = static_cast<client_link*>(c.get());
    if (l->moving && !l->dead && !run.hand(std::static_pointer_cast<client_link>(c)))
        run.move_failed(*l);
}

bool sql_run::front_hooks::written(const std::shared_ptr<http::server_conn>& c)
{
    // The client took what its database's shard answered: that shard's next answers are read again.
    auto* l = static_cast<client_link*>(c.get());
    if (std::exchange(l->hand_waits, false))
    {
        // The session that asked for the handover is done; its startup packet is still in `in`, for the owner.
        const bool moving = l->moving;
        if (!run.hand(std::static_pointer_cast<client_link>(c)))
        {
            if (moving)
                run.move_failed(*l);
            else if (l->my)
            {
                l->hand_to = -2;
                l->my->start();
            }
            else
            {
                l->hand_to = -2;
                l->s = std::make_unique<pg::server_session>(*l);
                serve(c);
            }
        }
        return c->dead;
    }
    if (l->exec)
        l->exec->repl_written();
    if (!l->relaying || !run.m_pumps)
        return false;
    if (auto p = l->pump.lock(); p && !p->dead && p->waiting && c->unsent() <= relay_window)
        run.m_pumps->resume(p);
    return false;
}

std::shared_ptr<http::server_conn> sql_run::pump_hooks::make_conn()
{
    return std::make_shared<pump_conn>();
}

void sql_run::pump_hooks::accepted(const std::shared_ptr<http::server_conn>& c)
{
    auto* p = static_cast<pump_conn*>(c.get());
    if (client_link* f = std::exchange(run.m_binding, nullptr))
        if (auto sp = run.shared_of(*f))
        {
            p->front = sp;
            f->pump = c;
        }
}

void sql_run::pump_hooks::serve(const std::shared_ptr<http::server_conn>& c)
{
    auto* p = static_cast<pump_conn*>(c.get());
    auto f = p->front.lock();
    if (!f || f->dead)
    {
        p->in.clear();
        return;
    }
    f->out.append(p->in.view());
    p->in.clear();
    run.m_front.flush(f);
    if (f->unsent() > relay_window)
        p->waiting = true;
}

bool sql_run::pump_hooks::written(const std::shared_ptr<http::server_conn>& c)
{
    // The database's shard took what the client sent: the client is read again.
    auto* p = static_cast<pump_conn*>(c.get());
    if (auto f = p->front.lock(); f && !f->dead && f->waiting && c->unsent() <= relay_window)
        run.m_front.resume(f);
    return false;
}

void sql_run::pump_hooks::closing(const std::shared_ptr<http::server_conn>& c)
{
    // The database's shard ended it: so ends the client's connection, once what it answered is out.
    auto* p = static_cast<pump_conn*>(c.get());
    if (auto f = p->front.lock(); f && !f->dead)
        run.end_client(*f);
}


// ── partitions over the shards (plan P3) ────────────────────────────────────

namespace
{

// A participant statement's answer as the coordinating shard reads it: an error, or the tag and the rows as text.
struct part_sink final : pg::result_sink
{
    db::db_error err;
    db::routine_answer a;
    size_t bytes{0};
    std::function<void()> copy_wanted;
    std::function<void()> done;
    void columns(std::span<const pg::column> cols) override
    {
        a.columns.clear();
        for (const pg::column& c : cols)
            a.columns.emplace_back(c.name, c.type_oid);
    }
    void row(std::span<const pg::text_value> v) override
    {
        if (bytes > most_range)
            return;
        std::vector<std::optional<std::string>> r;
        r.reserve(v.size());
        for (const pg::text_value& x : v)
        {
            bytes += x.text.size() + 8;
            r.push_back(x.null ? std::nullopt : std::optional<std::string>(std::string(x.text)));
        }
        a.rows.push_back(std::move(r));
    }
    void complete(std::string_view tag) override { a.tag = std::string(tag); }
    void suspended() override {}
    void empty() override {}
    void notice(const pg::sql_error&) override {}
    void error(const pg::sql_error& e) override
    {
        if (err.sqlstate.empty())
        {
            err = db::db_error{e.sqlstate, e.message};
            err.detail = e.detail;
        }
    }
    void copy_in(uint16_t, bool) override
    {
        if (copy_wanted)
            copy_wanted();
    }
    void copy_out(uint16_t, bool) override {}
    void copy_data(std::string_view) override {}
    void finished() override
    {
        if (done)
            std::exchange(done, nullptr)();
    }
};

std::string encode_part(const db::db_error& e, const db::routine_answer& a)
{
    writer w;
    w.flag(e.sqlstate.empty());
    if (!e.sqlstate.empty())
    {
        w.bytes(e.sqlstate);
        w.bytes(e.message);
        w.bytes(e.detail);
        return w.take();
    }
    w.bytes(a.tag);
    w.u32(static_cast<uint32_t>(a.columns.size()));
    for (const auto& [name, type] : a.columns)
    {
        w.bytes(name);
        w.u32(type);
    }
    w.u32(static_cast<uint32_t>(a.rows.size()));
    for (const auto& row : a.rows)
        for (size_t i = 0; i < a.columns.size(); ++i)
        {
            const bool null = i >= row.size() || !row[i];
            w.flag(null);
            if (!null)
                w.bytes(*row[i]);
        }
    return w.take();
}

bool decode_part(std::string_view in, db::db_error& e, db::routine_answer& a)
{
    reader r(in);
    bool ok = false;
    if (!r.flag(ok))
        return false;
    if (!ok)
        return r.bytes(e.sqlstate, 16) && r.bytes(e.message, most_row) && r.bytes(e.detail, most_row);
    uint32_t nc = 0, nr = 0;
    if (!r.bytes(a.tag, 256) || !r.u32(nc) || nc > 1600)
        return false;
    a.columns.resize(nc);
    for (auto& [name, type] : a.columns)
        if (!r.bytes(name, 1024) || !r.u32(type))
            return false;
    if (!r.u32(nr) || nr > r.left())
        return false;
    a.rows.resize(nr);
    for (auto& row : a.rows)
    {
        row.resize(nc);
        for (auto& v : row)
        {
            bool null = false;
            if (!r.flag(null))
                return false;
            if (!null && !r.bytes(v.emplace(), most_range))
                return false;
        }
    }
    a.count = db::tag_rows(a.tag);
    return true;
}

}   // namespace

uint32_t sql_run::home_slot(const std::string& database) const
{
    const auto g = global_view();
    const db::database_desc* d = g ? g->database(database) : nullptr;
    return d ? owner_of(*d) : m_shard;
}

void sql_run::part_make(const db::database_desc& of, uint32_t slot, std::function<void(db::db_error)> done)
{
    db::database_desc p;
    p.name = db::participant_name(of.id, slot);
    p.owner = of.owner;
    p.shard = slot;
    p.part_of = of.id;
    create_database(std::move(p), "", 0, [done = std::move(done)](db::db_error e) {
        // Two sessions making it at once: the other one's is as good.
        if (e.sqlstate == "42P04")
            e = {};
        done(std::move(e));
    });
}

void sql_run::part_run(const std::string& database, uint32_t slot, uint64_t key, const std::string& user,
                       std::string sql, std::string copy, bool fresh,
                       std::function<void(db::db_error, db::routine_answer)> done)
{
    const auto g = m_stopped ? nullptr : global_view();
    const db::database_desc* of = g ? g->database(database) : nullptr;
    if (!of || slot >= m_nshards)
        return done({"57P03", "database \"" + database + "\" has no participant on shard " + std::to_string(slot)}, {});
    const std::string name = db::participant_name(of->id, slot);
    const db::database_desc* p = g->database(name);
    if (!p)
        return part_make(*of, slot, [this, alive = m_alive, database, slot, key, user, sql = std::move(sql),
                                     copy = std::move(copy), fresh, done = std::move(done)](db::db_error e) mutable {
            if (!*alive)
                return;
            if (!e.sqlstate.empty())
                return done(e, {});
            part_run(database, slot, key, user, std::move(sql), std::move(copy), fresh, std::move(done));
        });
    const auto reply = [done = std::move(done)](std::string_view in) {
        db::db_error e;
        db::routine_answer a;
        if (!decode_part(in, e, a))
            return done({"57P03", "a participant shard did not answer"}, {});
        done(std::move(e), std::move(a));
    };
    const uint32_t to = owner_of(*p);
    if (to == m_shard || !m_peers)
        return part_route(name, key, user, std::move(sql), std::move(copy), fresh, false, 0, std::move(reply));
    writer w(frame(op_part));
    w.bytes(name);
    w.u64(key);
    w.bytes(user);
    w.bytes(sql);
    w.bytes(copy);
    w.flag(fresh);
    m_peers->call(to, w.take(), [alive = m_alive, reply = std::move(reply)](bool ok, std::string_view in) {
        if (*alive)
            reply(ok ? in : std::string_view{});
    });
}

void sql_run::part_here(std::string name, uint64_t key, std::string user, std::string sql, std::string copy,
                        bool fresh, int tries, std::function<void(std::string)> answer)
{
    if (m_stopped)
        return answer(encode_part({"57P03", "the participant's shard is stopping"}, {}));
    auto it = m_part_sessions.find(key);
    if (it == m_part_sessions.end())
    {
        const std::string_view head(sql);
        const bool opens =
            head.starts_with("BEGIN") || head.starts_with("COMMIT PREPARED") || head.starts_with("ROLLBACK PREPARED");
        // A statement from the middle of a transaction whose session ended here would run alone, in autocommit.
        if (!opens && !m_part_opening.contains(key))
            return answer(encode_part({"40001", "the participant's transaction on this shard has ended"}, {}));
        // The participant's row reaches this shard with socketley_global's next rows, its engine a turn after; what
        // follows a BEGIN that waits for it (COPY's statement) waits behind it.
        const auto d = m_dbs.find(name);
        if (!opens || d == m_dbs.end() || !d->second->ready())
        {
            if (tries >= 500)
            {
                m_part_opening.erase(key);
                return answer(encode_part({"57P03", "participant database did not open"}, {}));
            }
            if (opens)
                m_part_opening.insert(key);
            after(10, [this, name = std::move(name), key, user = std::move(user), sql = std::move(sql),
                       copy = std::move(copy), fresh, tries, answer = std::move(answer)]() mutable {
                part_here(std::move(name), key, std::move(user), std::move(sql), std::move(copy), fresh, tries + 1,
                          std::move(answer));
            });
            return;
        }
        m_part_opening.erase(key);
        part_session ps;
        ps.engine = d->second;
        ps.s = std::make_shared<db::db_session>(*ps.engine, user, name, true);
        ps.s->set_cluster(this);
        ps.s->be_participant();
        if (m_nodes)
            if (const auto g = global_view())
                if (const db::database_desc* p = g->database(name))
                {
                    ps.pinned = group_key(*p);
                    m_nodes->pin_lead(ps.pinned, true);
                }
        it = m_part_sessions.emplace(key, std::move(ps)).first;
    }
    part_session& ps = it->second;
    if (ps.running)
    {
        ps.queued.push_back(
            part_call{std::move(name), std::move(user), std::move(sql), std::move(copy), fresh, std::move(answer)});
        return;
    }
    ps.running = std::move(answer);
    auto sink = std::make_shared<part_sink>();
    auto s = ps.s;
    if (!copy.empty())
        sink->copy_wanted = [this, s, copy = std::move(copy)]() mutable {
            after(0, [s, copy = std::move(copy)] {
                s->copy_data(copy);
                s->copy_done(false, {});
            });
        };
    sink->done = [this, alive = m_alive, key, sink, s] {
        // The session answers on a later turn, outside its own call; one that part_end_here ended has answered.
        after(0, [this, alive, key, sink, s] {
            if (!*alive)
                return;
            const auto i = m_part_sessions.find(key);
            if (i == m_part_sessions.end() || i->second.s != s || !i->second.running)
                return;
            sink->a.count = db::tag_rows(sink->a.tag);
            std::exchange(i->second.running, nullptr)(encode_part(sink->err, sink->a));
            const auto j = m_part_sessions.find(key);
            if (j == m_part_sessions.end() || j->second.queued.empty())
                return;
            part_call next = std::move(j->second.queued.front());
            j->second.queued.pop_front();
            part_here(std::move(next.name), key, std::move(next.user), std::move(next.sql), std::move(next.copy),
                      next.fresh, 0, std::move(next.answer));
        });
    };
    // The sink's done holds the sink until the session answers; a stop that ends the session first lets go of it.
    ps.unhook = [weak = std::weak_ptr<part_sink>(sink)]() -> std::shared_ptr<void> {
        auto held = weak.lock();
        if (held)
        {
            const auto done = std::exchange(held->done, nullptr);
            const auto copy = std::exchange(held->copy_wanted, nullptr);
        }
        return held;
    };
    if (fresh)
        s->part_fresh();
    s->run(sql, *sink);
}

uint64_t sql_run::part_key()
{
    return (uint64_t(m_nodes ? m_nodes->self() : 0) << 56) | (uint64_t(m_shard) << 44) | ++m_part_seq;
}

uint64_t sql_run::part_boot()
{
    if (!m_part_boot)
        m_part_boot = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(
                                                std::chrono::system_clock::now().time_since_epoch())
                                                .count());
    return m_part_boot;
}

void sql_run::part_route(std::string name, uint64_t key, std::string user, std::string sql, std::string copy,
                         bool fresh, bool from_node, int tries, std::function<void(std::string)> answer)
{
    const auto g = m_nodes && !m_stopped ? global_view() : nullptr;
    const db::database_desc* p = g ? g->database(name) : nullptr;
    if (!p)
        return part_here(std::move(name), key, std::move(user), std::move(sql), std::move(copy), fresh, 0,
                         std::move(answer));
    // A new participant's lead goes to its node first: until then (3 s at most) its sessions wait for it, and one begun
    // on the lead before that keeps it until it ends (sql_nodes::pin_lead).
    const uint32_t settled = m_nodes->settled_leader(group_key(*p));
    const uint32_t to = tries < 300 ? settled : m_nodes->leader_number(group_key(*p));
    const uint32_t self = m_nodes->self();
    // A session's participant stays on the node its first statement ran on: a lead moved since ends the transaction.
    const auto was = m_part_forwarded.find(key);
    const bool here_before = m_part_sessions.count(key) != 0;
    if (to != sql_nodes::no_node &&
        ((from_node && to != self) || (was != m_part_forwarded.end() && was->second != to) || (here_before && to != self)))
        return answer(encode_part({"57P03", "participant database " + std::to_string(p->part_of) +
                                                "'s lead moved to another node during this transaction"}, {}));
    if (to == self)
        return part_here(std::move(name), key, std::move(user), std::move(sql), std::move(copy), fresh, 0,
                         std::move(answer));
    if (to == sql_nodes::no_node)
    {
        // No leader known yet, or the lead on its way to its node: an election or the group still opening here.
        if (tries >= 500)
            return answer(encode_part({"57P03", "no node leads a participant database of database " +
                                                    std::to_string(p->part_of)}, {}));
        after(10, [this, name = std::move(name), key, user = std::move(user), sql = std::move(sql),
                   copy = std::move(copy), fresh, tries, answer = std::move(answer)]() mutable {
            part_route(std::move(name), key, std::move(user), std::move(sql), std::move(copy), fresh, false, tries + 1,
                       std::move(answer));
        });
        return;
    }
    m_part_forwarded[key] = to;
    writer w(frame(op_part));
    w.bytes(name);
    w.u64(key);
    w.bytes(user);
    w.bytes(sql);
    w.bytes(copy);
    w.flag(fresh);
    // A statement there may run long; only a link that went down or a silent node ends the wait early.
    m_nodes->call(to, w.take(), 3600000, [alive = m_alive, answer = std::move(answer)](bool ok, std::string_view in) {
        if (*alive)
            answer(ok && !in.empty() ? std::string(in)
                                     : encode_part({"57P03", "the node leading a participant database did not answer"}, {}));
    });
}

void sql_run::part_hold_leader(const std::string& database, std::function<void(db::db_error, std::function<void()>)> held)
{
    if (!m_nodes)
        return held({}, {});
    const auto g = global_view();
    const db::database_desc* d = g ? g->database(database) : nullptr;
    uint32_t to = d ? m_nodes->leader_number(group_key(*d)) : sql_nodes::no_node;
    if (to == sql_nodes::no_node)
        to = m_nodes->lead_node();
    if (to == m_nodes->self())
        return held({}, {});
    if (to == sql_nodes::no_node)
        return held({"57P03", "no node leads database \"" + database + "\""}, {});
    const uint64_t id = (uint64_t(m_nodes->self()) << 56) | (uint64_t(m_shard) << 44) | ++m_part_hold_seq;
    const auto ask = [&](op o) {
        writer w(frame(o));
        w.bytes(database);
        w.u64(id);
        return w.take();
    };
    m_nodes->call(to, ask(op_part_hold), 65000, [this, alive = m_alive, to, database, release = ask(op_part_unhold),
                                                 held = std::move(held)](bool ok, std::string_view in) mutable {
        if (!*alive)
            return;
        // No answer, or "0" from a node that no longer leads: the lead moved before this node learned it; a retry finds it.
        if (!ok || in != "1")
            return held({"40001", "could not serialize access: this node could not learn whether database \"" + database +
                                      "\"'s leader holds its commits for a read over several shards; try again"}, {});
        auto let_go = [this, alive, to, release = std::move(release)] {
            if (*alive && m_nodes)
                m_nodes->call(to, release, 10000, [](bool, std::string_view) {});
        };
        // This node's copy, which the owner shard's group keeps, has every commit the leader answered before the hold.
        part_fresh(database, [held = std::move(held), let_go = std::move(let_go)](bool fresh) mutable {
            if (!fresh)
            {
                let_go();
                return held({"40001", "could not serialize access: this node could not learn its database's leader's "
                                      "commit index for a read over several shards; try again"}, {});
            }
            held({}, std::move(let_go));
        });
    });
}

void sql_run::part_fresh(const std::string& database, std::function<void(bool)> done)
{
    const auto g = global_view();
    const db::database_desc* d = g ? g->database(database) : nullptr;
    if (!d || !m_nodes)
        return done(false);
    if (owner_of(*d) == m_shard || !m_peers)
        return m_nodes->read_index(group_key(*d), std::move(done));
    writer w(frame(op_part_fresh));
    w.bytes(database);
    m_peers->call(owner_of(*d), w.take(), [alive = m_alive, done = std::move(done)](bool ok, std::string_view in) {
        if (*alive)
            done(ok && in == "1");
    });
}

void sql_run::part_hold_here(std::string name, uint64_t id, int tries, std::function<void(std::string)> answer)
{
    const auto g = m_stopped ? nullptr : global_view();
    const db::database_desc* d = g ? g->database(name) : nullptr;
    const auto it = m_dbs.find(name);
    // Only the leader's commits over several shards count; a node that lost the lead holds nothing.
    if (!d || it == m_dbs.end() || !it->second->ready() || (m_nodes && !m_nodes->leads(group_key(*d))))
        return answer("0");
    const db::disk_store* st = it->second->store_if();
    db::shared_pages* sh = st ? st->shared() : nullptr;
    if (!sh)
        return answer("1");
    if (!sh->part_read_begin())
    {
        // A commit over several shards is on its way: held once it ends, as a reader here waits.
        if (tries >= 60000)
            return answer("0");
        after(1, [this, name = std::move(name), id, tries, answer = std::move(answer)]() mutable {
            part_hold_here(std::move(name), id, tries + 1, std::move(answer));
        });
        return;
    }
    m_part_holds[id] = part_held{it->second, socketley::wall::now_ms()};
    answer("1");
}

void sql_run::part_unhold_here(uint64_t id)
{
    const auto it = m_part_holds.find(id);
    if (it == m_part_holds.end())
        return;
    if (const db::disk_store* st = it->second.e->store_if(); st && st->shared())
        st->shared()->part_read_done();
    m_part_holds.erase(it);
}

void sql_run::part_end(uint64_t key)
{
    part_end_here(key);
    if (!sharded() || !m_peers)
        return;
    writer w(frame(op_part_end));
    w.u64(key);
    const std::string payload = w.take();
    for (uint32_t s = 0; s < m_nshards; ++s)
        if (s != m_shard)
            m_peers->call(s, payload, [](bool, std::string_view) {});
}

void sql_run::part_end_here(uint64_t key)
{
    if (const auto f = m_part_forwarded.find(key); f != m_part_forwarded.end())
    {
        // The sessions on the participant's leading node end there.
        if (m_nodes)
        {
            writer w(frame(op_part_end));
            w.u64(key);
            m_nodes->call(f->second, w.take(), 10000, [](bool, std::string_view) {});
        }
        m_part_forwarded.erase(f);
    }
    const auto it = m_part_sessions.find(key);
    if (it == m_part_sessions.end())
        return;
    // A statement still running there ends with its session, which rolls its open transaction back; every call still
    // waiting is answered, so the coordinator's holds over the shards end with it.
    auto s = std::move(it->second);
    m_part_sessions.erase(it);
    if (s.pinned && m_nodes)
        m_nodes->pin_lead(s.pinned, false);
    const std::string gone = encode_part({"57P01", "the session that asked ended"}, {});
    if (s.running)
        s.running(gone);
    for (part_call& c : s.queued)
        c.answer(gone);
    after(0, [s = std::move(s)] {});
}

void sql_run::part_outcome_here(const std::string& name, const std::string& gid, std::function<void(int)> done)
{
    // Asked from another node, which reaches this shard whatever shard owns the database.
    const auto g = global_view();
    const db::database_desc* d = g ? g->database(name) : nullptr;
    if (d && owner_of(*d) != m_shard && m_peers)
    {
        writer w(frame(op_part_outcome));
        w.bytes(name);
        w.bytes(gid);
        return m_peers->call(owner_of(*d), w.take(), [done = std::move(done)](bool ok, std::string_view in) {
            done(ok && in.size() == 1 ? in[0] - '1' : -1);
        });
    }
    const auto it = m_dbs.find(name);
    // Only the leader's copy has every decision answered; a follower's may not have the last one yet.
    if (!d || it == m_dbs.end() || !it->second->ready() || (m_nodes && !m_nodes->leads(group_key(*d))))
        return done(-1);
    auto t = it->second->txns().begin(0, db::txn_options{});
    if (db::db_error e = t->statement_begin())
        return done(-1);
    auto row = std::make_shared<std::string>();
    auto key = std::make_shared<std::string>(db::part_decision_key(gid));
    auto run = std::make_shared<std::function<void()>>();
    *run = [t, row, key, done, weak = std::weak_ptr<std::function<void()>>(run)] {
        const db::step st = t->get(db::catalog_tree, *key, *row, [self = weak.lock()] {
            if (self)
                (*self)();
        });
        if (st == db::step::wait)
            return;
        t->rollback();
        done(st == db::step::row ? 1 : st == db::step::end ? 0 : -1);
    };
    (*run)();
}

void sql_run::part_resolve_tick()
{
    // A participant prepared longer ago than any coordinator waits learns the outcome from the database it serves.
    const int64_t now_ms = socketley::wall::now_ms();
    if (m_stopped || now_ms - m_part_resolved_ms < 1000)
        return;
    m_part_resolved_ms = now_ms;
    // Holds of readers on other nodes last one statement: one left by a node that went away is let go.
    for (auto it = m_part_holds.begin(); it != m_part_holds.end();)
        if (now_ms - it->second.at_ms > 60000)
        {
            if (const db::disk_store* st = it->second.e->store_if(); st && st->shared())
                st->shared()->part_read_done();
            it = m_part_holds.erase(it);
        }
        else
            ++it;
    const auto g = global_view();
    if (!g)
        return;
    const int64_t now_us = now_ms * 1000 - 946684800000000LL;
    for (auto& [name, e] : m_dbs)
    {
        if (name.empty() || name.front() != '\x1f' || !e->ready())
            continue;
        const db::database_desc* p = g->database(name);
        if (!p || owner_of(*p) != m_shard || (m_nodes && !m_nodes->leads(group_key(*p))))
            continue;
        const db::database_desc* of = nullptr;
        for (const db::database_desc& d : g->databases())
            if (d.id == p->part_of)
                of = &d;
        for (const auto& [gid, x] : e->txns().prepared())
        {
            if (!db::txn_manager::is_participant(gid) || x.finishing || now_us - x.at_us < 30000000 ||
                m_part_resolving.count(gid))
                continue;
            m_part_resolving.insert(gid);
            const std::string mine = gid.substr(1);
            // The decision is the transaction's, under its gid without this participant's "_<slot>".
            const std::string decision = mine.substr(0, mine.rfind('_'));
            const auto settle = [this, alive = m_alive, name, mine, gid, role = p->owner](int outcome) {
                if (!*alive)
                    return;
                if (outcome < 0)
                    return void(m_part_resolving.erase(gid));
                part_settle(name, mine, role, outcome == 1);
            };
            // With --nodes the decision is read where the database leads, whose copy has every commit answered.
            const uint32_t lead = m_nodes ? m_nodes->lead_node() : sql_nodes::no_node;
            if (!of)
                settle(0);
            else if (m_nodes && lead != m_nodes->self())
            {
                writer w(frame(op_part_outcome));
                w.bytes(of->name);
                w.bytes(decision);
                m_nodes->call(lead, w.take(), 10000, [settle](bool ok, std::string_view in) {
                    settle(ok && in.size() == 1 ? in[0] - '1' : -1);
                });
            }
            else if (owner_of(*of) == m_shard || !m_peers)
                part_outcome_here(of->name, decision, settle);
            else
            {
                writer w(frame(op_part_outcome));
                w.bytes(of->name);
                w.bytes(decision);
                m_peers->call(owner_of(*of), w.take(), [settle](bool ok, std::string_view in) {
                    settle(ok && in.size() == 1 ? in[0] - '1' : -1);
                });
            }
        }
    }
}

int sql_run::part_prepared_here(const std::string& name, const std::string& gid)
{
    const auto it = m_dbs.find(name);
    if (it == m_dbs.end() || !it->second->ready())
        return -1;
    // A follower's copy may not have the leader's last COMMIT PREPARED yet.
    if (m_nodes)
    {
        const auto g = global_view();
        const db::database_desc* p = g ? g->database(name) : nullptr;
        if (!p || !m_nodes->leads(group_key(*p)))
            return -1;
    }
    return it->second->txns().prepared().contains(db::txn_manager::participant_gid(gid)) ? 1 : 0;
}

void sql_run::part_prepared_at(const std::string& name, const std::string& gid, bool from_node,
                               std::function<void(int)> done)
{
    const auto g = global_view();
    const db::database_desc* p = g ? g->database(name) : nullptr;
    if (!p)
        return done(g ? 0 : -1);
    writer w(frame(op_part_prepared));
    w.bytes(name);
    w.bytes(gid);
    w.u8(from_node);
    const auto back = [done](bool ok, std::string_view in) { done(ok && in.size() == 1 ? in[0] - '1' : -1); };
    // The participant's own shard knows which node leads it: only that shard asks another node.
    if (owner_of(*p) != m_shard && m_peers)
        return m_peers->call(owner_of(*p), w.take(), back);
    if (m_nodes)
    {
        const uint32_t to = m_nodes->leader_number(group_key(*p));
        if (to == sql_nodes::no_node || (from_node && to != m_nodes->self()))
            return done(-1);
        if (to != m_nodes->self())
            return m_nodes->call(to, w.take(), 10000, back);
    }
    done(part_prepared_here(name, gid));
}

void sql_run::part_sweep_tick(int64_t now_ms)
{
    if (m_stopped || m_part_sweeps || now_ms - m_part_swept_ms < 60000)
        return;
    m_part_swept_ms = now_ms;
    const auto g = global_view();
    if (!g)
        return;
    for (auto& [name, e] : m_dbs)
    {
        const db::database_desc* d = name.empty() || name.front() == '\x1f' || !e->ready() ? nullptr : g->database(name);
        if (d && owner_of(*d) == m_shard && (!m_nodes || m_nodes->leads(group_key(*d))))
            part_sweep(e, d->id);
    }
}

void sql_run::part_sweep(std::shared_ptr<db::db_engine> e, db::oid id)
{
    struct sweep
    {
        std::shared_ptr<db::txn> t;
        std::unique_ptr<db::txn_cursor> cur;
        std::vector<std::pair<std::string, std::vector<uint32_t>>> rows;   // a decision's key, its participants' slots
        std::vector<int> settled;                                         // per row, its participants not answered no
        size_t asked{0};
    };
    auto sw = std::make_shared<sweep>();
    sw->t = e->txns().begin(0, db::txn_options{});
    if (db::db_error err = sw->t->statement_begin())
        return;
    const std::string from = db::part_decision_key({});
    sw->cur = sw->t->scan(db::catalog_tree, from, false, db::keys::prefix_end(from));
    ++m_part_sweeps;
    // Each decision's participants asked whether they still hold it prepared; one that is not known keeps it.
    const auto ask = [this, alive = m_alive, e, id, sw, from] {
        const auto g = global_view();
        const auto finish = [this, e, sw] {
            std::vector<std::string> gone;
            for (size_t i = 0; i < sw->rows.size(); ++i)
                if (sw->settled[i] == 0)
                    gone.push_back(sw->rows[i].first);
            --m_part_sweeps;
            if (gone.empty())
                return;
            auto w = e->txns().begin(0, db::txn_options{});
            if (db::db_error err = w->statement_begin())
                return;
            for (const std::string& k : gone)
                if (db::db_error err = w->erase(db::catalog_tree, k))
                    return w->rollback();
            w->commit([n = gone.size()](db::db_error err, uint64_t) {
                if (err.sqlstate.empty())
                    LOG_INFO(("sql: " + std::to_string(n) + " decisions of settled commits over shards erased").c_str());
            });
        };
        sw->settled.assign(sw->rows.size(), 0);
        size_t want = 0;
        for (const auto& [k, slots] : sw->rows)
            want += slots.size();
        if (!g || want == 0)
            return finish();
        sw->asked = want;
        for (size_t i = 0; i < sw->rows.size(); ++i)
            for (const uint32_t s : sw->rows[i].second)
            {
                const auto one = [alive, sw, i, finish](int prepared) {
                    if (!*alive)
                        return;
                    sw->settled[i] += prepared != 0;
                    if (--sw->asked == 0)
                        finish();
                };
                const std::string gid = sw->rows[i].first.substr(from.size()) + "_" + std::to_string(s);
                part_prepared_at(db::participant_name(id, s), gid, false, one);
            }
    };
    auto read = std::make_shared<std::function<void()>>();
    *read = [this, alive = m_alive, e, sw, ask, weak = std::weak_ptr<std::function<void()>>(read)] {
        if (!*alive)
            return;
        for (;;)
        {
            std::string_view k, row;
            const db::step st = sw->cur->next(k, row);
            if (st == db::step::wait)
            {
                sw->cur->when_ready([self = weak.lock()] {
                    if (self)
                        (*self)();
                });
                return;
            }
            if (st != db::step::row || !db::is_part_decision_key(k) || sw->rows.size() >= 256)
                break;
            // One the next commit over several shards erases anyway is left to it.
            const auto& pending = e->part_decided();
            if (std::find(pending.begin(), pending.end(), k) != pending.end())
                continue;
            std::vector<uint32_t> slots;
            for (size_t at = 0; at < row.size();)
            {
                size_t end = row.find(',', at);
                if (end == std::string_view::npos)
                    end = row.size();
                slots.push_back(static_cast<uint32_t>(std::strtoul(std::string(row.substr(at, end - at)).c_str(),
                                                                    nullptr, 10)));
                at = end + 1;
            }
            sw->rows.emplace_back(std::string(k), std::move(slots));
        }
        sw->cur.reset();
        sw->t->rollback();
        ask();
    };
    (*read)();
}

void sql_run::part_settle(const std::string& name, const std::string& gid, const std::string& role, bool commit)
{
    const auto it = m_dbs.find(name);
    const std::string key = std::string(1, '\0') + gid;
    if (it == m_dbs.end())
        return void(m_part_resolving.erase(key));
    auto s = std::make_shared<db::db_session>(*it->second, role, name, true);
    s->set_cluster(this);
    s->participant(true);
    auto sink = std::make_shared<part_sink>();
    sink->done = [this, alive = m_alive, sink, s, key, gid, commit] {
        after(0, [this, alive, sink, s, key, gid, commit] {
            if (!*alive)
                return;
            if (!sink->err.sqlstate.empty())
                LOG_WARN(("sql: participant " + gid + " not settled: " + sink->err.message).c_str());
            else
                LOG_INFO(("sql: participant " + gid + (commit ? " committed" : " rolled back") + " after a restart").c_str());
            m_part_resolving.erase(key);
        });
    };
    s->run(std::string(commit ? "COMMIT" : "ROLLBACK") + " PREPARED '" + gid + "'", *sink);
}

}   // namespace socketley::sql
