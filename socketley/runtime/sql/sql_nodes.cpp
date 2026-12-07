#include "sql_nodes.h"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <charconv>
#include <cstring>
#include <filesystem>

#include "db_checkpoint.h"
#include "sql_instance.h"
#include "sql_run.h"
#include "../../shared/cluster/raft_codec.h"
#include "../../shared/loop/event_loop.h"
#include "../../shared/persist/read_file.h"
#include "../../shared/util/byte_codec.h"
#include "../../shared/util/logging.h"
#include "../../shared/util/random_id.h"
#include "../../shared/util/wall_clock.h"

namespace socketley::sql
{

namespace
{
constexpr int64_t tick_ms = 100;
// A bundle's piece (replicated_log::piece_bytes) is under the links' 16 MiB frame with an append's 12 entries of them.
// The pieces of a large commit in the log and not yet committed, past which the next waits for commits.
constexpr size_t piece_window = 64;
// The pieces a live follower may lag behind the leader, under raft's release_window (64 MiB) so what it still lacks is
// sent from memory and never read back from the leader's WAL on its loop.
constexpr size_t follower_window = 48;
// The pieces a live follower that holds committed entries not yet in its pages may stand behind the leader's last
// entry, those handed to it and those still to come, so its memory does not grow with a commit whose pages it writes
// slower than the leader proposes them; above piece_window, so one that keeps up is never held. Its word counts 1 s.
constexpr size_t apply_window = 96;
constexpr int64_t behind_valid_ms = 1000;
// A leadership lost this long ago leaves its proposals' answers to be: 40003.
constexpr int64_t abandon_after_ms = 5000;
// A copy of the leader's checkpoint asked again after a refusal or with no leader known, and when no piece came.
constexpr int64_t copy_retry_ms = 1000;
constexpr int64_t copy_stall_ms = 10000;
constexpr uint64_t copy_writeback_piece = 4u << 20;
constexpr int64_t handover_retry_ms = 1000;
// A read round the leader did not answer in two election timeouts: lost with a link, or no leader any more.
constexpr int64_t read_wait_ms = 2000;
}   // namespace

// ── a group ─────────────────────────────────────────────────────────────────

bool sql_group::leads() const
{
    // A new leader takes writes once it applied every entry of earlier terms, so its commit stamps follow theirs.
    return m_group.is_open() && m_group.core().current_role() == raft::role::leader &&
           m_group.applied() >= m_group.core().term_start() && !m_copying && m_fatal.empty();
}

std::string sql_group::leader() const
{
    return m_nodes.leader_of(m_key);
}

void sql_group::read_index(std::function<void(bool)> done)
{
    m_nodes.read_index(m_key, std::move(done));
}

bool sql_group::may_propose(std::string& sqlstate, std::string& message) const
{
    if (!m_fatal.empty())
    {
        sqlstate = "58030";
        message = "could not write database " + m_name + "'s log on this node (" + m_fatal +
                  "); this node takes no more of its commits";
        return false;
    }
    if (!leads())
    {
        sqlstate = "25006";
        const std::string at = m_nodes.leader_of(m_key);
        message = "cannot execute a write here: this node (" + m_nodes.m_nodes.self + ") does not lead database " +
                  m_name + (at.empty() ? "; no leader is known now" : "; its leader is " + at);
        return false;
    }
    return true;
}

bool sql_group::propose_piece(std::string piece, char kind, uint64_t& index, uint64_t& term, std::string& sqlstate,
                              std::string& message)
{
    if (!may_propose(sqlstate, message))
        return false;
    piece.insert(piece.begin(), kind);
    const raft::proposal p = m_group.propose(std::move(piece));
    if (p.status != raft::propose_status::ok)
    {
        // Pieces already in the log without their last are passed over by every node.
        sqlstate = p.status == raft::propose_status::not_leader ? "25006" : "40001";
        message = p.status == raft::propose_status::not_leader
                      ? "cannot execute a write here: this node no longer leads database " + m_name
                  : p.status == raft::propose_status::transferring
                      ? "could not serialize access: database " + m_name +
                            "'s leadership is moving to another node; try again there"
                      : "could not serialize access: database " + m_name +
                            "'s log has too many entries waiting for most nodes; try again";
        return false;
    }
    index = p.index;
    term = p.term;
    return true;
}

bool sql_group::propose(std::string bundle, uint64_t& index, uint64_t& term, std::string& sqlstate,
                        std::string& message)
{
    if (bundle.size() <= piece_bytes)
        return propose_piece(std::move(bundle), 'B', index, term, sqlstate, message);
    for (size_t at = 0; at < bundle.size(); at += piece_bytes)
    {
        const size_t n = std::min(piece_bytes, bundle.size() - at);
        if (!propose_piece(bundle.substr(at, n), at == 0 ? 'F' : at + n == bundle.size() ? 'L' : 'P', index, term,
                           sqlstate, message))
            return false;
    }
    return true;
}

size_t sql_group::room() const
{
    // Not leading: the next piece is proposed, and refused.
    if (!leads())
        return SIZE_MAX;
    const raft::node& c = m_group.core();
    const uint64_t out = c.last_index() - c.commit_index();
    const uint64_t lag = c.last_index() - std::min(c.slowest_active_match(), c.last_index());
    size_t behind = 0;
    const int64_t now_ms = socketley::wall::now_ms();
    for (const sql_group::behind_at& b : m_behind)
        if (b.bytes && now_ms - b.at_ms <= behind_valid_ms)
            behind = std::max<size_t>(behind, c.last_index() - std::min(b.seen, c.last_index()) +
                                                  b.bytes / db::replicated_log::piece_bytes);
    if (out >= piece_window || lag >= follower_window || behind >= apply_window)
        return 0;
    return std::min({piece_window - out, follower_window - lag, apply_window - behind});
}

void sql_group::checkpointed(uint64_t index)
{
    // socketley_global's log is kept whole, so a node behind it catches up by its entries and never swaps the engine
    // every session's catalog reads; its entries are the rare changes of databases and roles.
    if (m_key == 0)
        return;
    // The snapshot names the checkpoint alone: a node that needs it copies the leader's page file then.
    socketley::bytes::writer w;
    w.u64(index);
    m_group.compact(index, w.take());
}

void sql_group::deliver(uint64_t index, uint64_t term, std::string_view data)
{
    if (m_store && !m_copying && m_held.empty())
    {
        const char kind = data.empty() ? '\0' : data.front();
        const bool known = kind == 'B' || kind == 'F' || kind == 'P' || kind == 'L' || kind == 'R';
        return m_store->committed(index, term, known ? kind : '\0', known ? data.substr(1) : std::string_view());
    }
    raft::entry e;
    e.index = index;
    e.term = term;
    e.data = std::string(data);
    m_held.emplace_back(std::move(e), true);
}

void sql_group::applied(const std::shared_ptr<const raft::snapshot>& restore, const std::vector<raft::entry>& committed)
{
    // A snapshot past what this node's store holds: the leader's checkpoint is copied, and what commits after waits.
    if (restore)
    {
        socketley::bytes::reader r(restore->data);
        uint64_t ckpt = 0;
        if (!r.u64(ckpt))
            ckpt = restore->index;
        const uint64_t have = m_store ? std::max(m_store->seen_index(), m_store->checkpoint_index()) : 0;
        if (ckpt > have)
        {
            m_copying = true;
            m_held.clear();
            m_nodes.ask_copy(*this);
        }
    }
    for (const raft::entry& e : committed)
        deliver(e.index, e.term, e.type == raft::entry_type::normal ? std::string_view(e.data) : std::string_view());
}

// ── the node ────────────────────────────────────────────────────────────────

sql_nodes::sql_nodes(sql_run& run, event_loop& loop, const cluster::nodes_config& nodes, uint32_t shard)
    : m_run(run), m_loop(loop), m_nodes(nodes), m_shard(shard),
      m_links(loop, "socketley-sql-node", "sql " + std::string(run.owner().get_name()))
{
}

sql_nodes::~sql_nodes()
{
    *m_alive = false;
    for (auto& [k, c] : m_copies)
        if (c.fd >= 0)
            ::close(c.fd);
    for (auto& c : m_sending)
        ::close(c.fd);
}

bool sql_nodes::start(std::string& why)
{
    // Shard s speaks on the node port plus s, to the same shard of the others.
    cluster::nodes_config mine = m_nodes;
    for (auto& n : mine.nodes)
    {
        if (uint32_t(n.node_port) + m_shard > 65535)
            return why = "node " + n.name + "'s node port plus shard " + std::to_string(m_shard) + " is past 65535", false;
        n.node_port = static_cast<uint16_t>(n.node_port + m_shard);
    }
    cluster::node_links::hooks h;
    h.on_frame = [this](uint32_t from, char tag, std::string_view body) { return on_frame(from, tag, body); };
    const auto& o = m_run.owner();
    if (!m_links.start(mine, std::string(o.get_cert_path()), std::string(o.get_key_path()), std::string(o.get_bind_address()),
                       std::move(h), why))
        return false;
    m_links.dial_all();
    return true;
}

void sql_nodes::stop()
{
    m_stopped = true;
    end_calls(true);
    for (auto& [k, g] : m_groups)
    {
        g->m_group.stop();
        if (g->m_store)
            g->m_store->abandon_pending("the runtime stopped while this commit was being replicated; whether it "
                                        "committed is not known");
    }
    m_links.stop();
}

bool sql_nodes::drained() const
{
    return m_links.drained();
}

sql_group* sql_nodes::group(uint64_t key)
{
    const auto it = m_groups.find(key);
    return it == m_groups.end() ? nullptr : it->second.get();
}

sql_group* sql_nodes::open_group(uint64_t key, const std::string& name, const std::string& dir, std::string& why)
{
    if (auto* g = group(key))
        return g;
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    if (ec)
        return why = dir + " could not be made: " + ec.message(), nullptr;
    // A participant database's name is "\x1f<oid>.<slot>": its slots' leads go round the nodes.
    uint32_t pref = no_node;
    if (const size_t dot = name.rfind('.'); !name.empty() && name.front() == '\x1f' && dot != std::string::npos)
    {
        uint32_t slot = 0;
        const auto [end, ec] = std::from_chars(name.data() + dot + 1, name.data() + name.size(), slot);
        if (ec == std::errc{} && end == name.data() + name.size() && !m_nodes.nodes.empty())
            pref = slot % static_cast<uint32_t>(m_nodes.nodes.size());
    }
    auto g = std::make_unique<sql_group>(*this, key, name, pref);
    g->m_dir = dir + "/raft";
    // Founded alike on every node from the file: the voters it names, the other nodes learners.
    raft::persisted fresh;
    for (const auto& n : m_nodes.nodes)
        (m_nodes.is_voter(n.name) ? fresh.snap.voters : fresh.snap.learners).push_back(raft_id(n.number));
    raft::options o;
    o.id = raft_id(m_nodes.self_node()->number);
    o.election_ticks = 10;
    o.heartbeat_ticks = 1;
    o.max_append_entries = 12;
    // A large commit's pieces leave memory once applied and replicated; a follower further behind reads them from disk.
    o.release_bytes = 64u << 10;
    // A slow follower's link holds at most this much of a large commit, so the catalog's heartbeats on it stay on time.
    o.max_msg_bytes = 4u << 20;
    o.max_inflight_bytes = 32u << 20;
    o.seed = socketley::random_u64();
    o.persist_commit = true;
    raft::raft_group::hooks h;
    sql_group* raw = g.get();
    h.send = [this, key](const raft::message& m) { send_raft(key, m); };
    h.apply = [raw](const std::shared_ptr<const raft::snapshot>& restore, const std::vector<raft::entry>& committed) {
        raw->applied(restore, committed);
    };
    h.on_soft = [this, raw, key](const raft::soft_state& s) {
        const bool leader = s.role == raft::role::leader;
        if (leader == raw->m_led)
            return;
        raw->m_led = leader;
        raw->m_lost_ms = leader ? 0 : socketley::wall::now_ms();
        LOG_INFO(("sql " + std::string(m_run.owner().get_name()) + ": database " + raw->m_name + " term " +
                  std::to_string(s.term) + ": " +
                  (leader ? std::string("this node leads it")
                          : "this node follows (last heard from " + silence(raw->m_lost_ms) + ")")).c_str());
        if (on_leadership)
            on_leadership(key, leader);
    };
    h.on_fatal = [this, raw](const std::string& w) {
        LOG_ERROR(("sql " + std::string(m_run.owner().get_name()) + ": database " + raw->m_name +
                   "'s log could not be written (" + w + "); this node takes no more of its commits").c_str());
        raw->m_fatal = w.empty() ? std::string("the write failed") : w;
        // The group writes and sends nothing more, so whatever waits on it is answered now.
        if (raw->m_store)
            raw->m_store->abandon_pending("database " + raw->m_name + "'s log could not be written on this node (" +
                                          raw->m_fatal + "); whether this commit committed is not known");
        auto reads = std::move(raw->m_reads);
        raw->m_reads.clear();
        for (auto& [r, rw] : reads)
            rw.done(false);
    };
    h.reads = [raw](const std::vector<raft::read_state>& reads) {
        for (const raft::read_state& rs : reads)
        {
            auto it = raw->m_reads.find(rs.request);
            if (it == raw->m_reads.end())
                continue;
            auto fn = std::move(it->second.done);
            raw->m_reads.erase(it);
            if (!raw->m_store)
            {
                fn(false);
                continue;
            }
            raw->m_store->when_published(rs.index, [fn = std::move(fn)] { fn(true); });
        }
    };
    std::string data;
    // The group's snapshots are checkpoints the store names itself: none made from an applied index.
    g->m_group.compact_every = UINT64_MAX / 2;
    if (!g->m_group.open(m_loop, g->m_dir, o, &fresh, std::move(h), data, why))
        return nullptr;
    raw = g.get();
    m_groups[key] = std::move(g);
    return raw;
}

void sql_nodes::attach(uint64_t key, db::disk_store* store)
{
    sql_group* g = group(key);
    if (!g)
        return;
    // A copy read from the store it lets go of ends: the node that asked asks again.
    if (store != g->m_store)
        std::erase_if(m_sending, [&](const copy_out& c) { return c.key == key && (::close(c.fd), true); });
    g->m_store = store;
    if (!store || g->m_copying)
        return;
    for (auto& [e, ok] : std::exchange(g->m_held, {}))
        g->deliver(e.index, e.term, e.data);
}

void sql_nodes::close_group(uint64_t key)
{
    auto it = m_groups.find(key);
    if (it == m_groups.end())
        return;
    it->second->m_group.stop();
    for (auto& [r, rw] : std::exchange(it->second->m_reads, {}))
        rw.done(false);
    m_groups.erase(it);
    end_copy_in(key);
    std::erase_if(m_sending, [&](const copy_out& c) { return c.key == key && (::close(c.fd), true); });
}

bool sql_nodes::leads(uint64_t key) const
{
    const auto it = m_groups.find(key);
    return it != m_groups.end() && it->second->leads();
}

std::string sql_nodes::leader_of(uint64_t key) const
{
    const auto it = m_groups.find(key);
    if (it == m_groups.end() || !it->second->m_group.is_open())
        return {};
    const raft::node_id l = it->second->m_group.core().leader();
    if (l == raft::no_node || l - 1 >= m_nodes.nodes.size())
        return {};
    const auto& n = m_nodes.nodes[l - 1];
    return "node " + n.name + " at " + n.client_host + ":" + std::to_string(n.client_port);
}

void sql_nodes::read_index(uint64_t key, std::function<void(bool)> done)
{
    sql_group* g = group(key);
    if (!g || !g->m_group.is_open())
        return done(false);
    const uint64_t request = m_next_request++;
    g->m_reads[request] = sql_group::read_wait{std::move(done), socketley::wall::now_ms() + read_wait_ms};
    if (!g->m_group.read_index(request))
    {
        auto fn = std::move(g->m_reads[request].done);
        g->m_reads.erase(request);
        fn(false);
    }
}

void sql_nodes::send_raft(uint64_t key, const raft::message& m)
{
    socketley::bytes::writer w;
    w.u64(key);
    std::string body = w.take();
    body += raft::wire::encode(m);
    m_links.send(static_cast<uint32_t>(m.to - 1), 'R', body);
}

std::string sql_nodes::silence(int64_t now_ms) const
{
    std::string out;
    for (size_t i = 0; i < m_nodes.nodes.size(); ++i)
        if (m_nodes.nodes[i].name != m_nodes.self)
        {
            const int64_t at = i < m_heard_ms.size() ? m_heard_ms[i] : 0;
            out += (out.empty() ? "" : ", ") + m_nodes.nodes[i].name + " " +
                   (at ? std::to_string(now_ms - at) + " ms ago" : std::string("never"));
        }
    return out;
}

bool sql_nodes::on_frame(uint32_t from, char tag, std::string_view body)
{
    if (m_heard_ms.size() < m_nodes.nodes.size())
        m_heard_ms.resize(m_nodes.nodes.size(), 0);
    if (from < m_heard_ms.size())
        m_heard_ms[from] = socketley::wall::now_ms();
    socketley::bytes::reader r(body);
    uint64_t key = 0;
    if (!r.u64(key))
        return false;
    const std::string_view rest = body.substr(8);
    switch (tag)
    {
        case 'R':
        {
            raft::wire::frame f;
            if (!raft::wire::decode(rest, f) || f.kind != raft::wire::kind::message || f.msg.from != raft_id(from))
                return false;
            // A database this node has not opened yet (its CREATE not applied here) hears nothing: the leader sends
            // again once it has.
            if (sql_group* g = group(key))
            {
                // A node copying the database would hand on a lead it took at once, so it takes none handed to it.
                if (g->m_copying && f.msg.type == raft::msg_type::timeout_now)
                    return true;
                g->m_group.step(f.msg);
            }
            return true;
        }
        case 'A':
        {
            uint64_t bytes = 0, seen = 0;
            if (!r.u64(bytes) || !r.u64(seen))
                return false;
            sql_group* g = group(key);
            if (!g || from >= m_nodes.nodes.size())
                return true;
            if (g->m_behind.size() < m_nodes.nodes.size())
                g->m_behind.resize(m_nodes.nodes.size());
            const uint64_t was = g->m_behind[from].bytes;
            g->m_behind[from] = {bytes, seen, socketley::wall::now_ms()};
            // Less unread than it said before: the next pieces may go.
            if (bytes < was && g->m_store && g->leads())
                g->m_store->room_opened();
            return true;
        }
        case 'G':
        {
            uint64_t cookie = 0;
            if (!r.u64(cookie))
                return false;
            serve_copy(from, key, cookie);
            return true;
        }
        case 'P':
            // `key` is the caller's request here; 'C' and 'H' are the links' own greeting.
            if (on_call)
                on_call(from, key, rest);
            return true;
        case 'p':
        {
            const auto it = m_calls.find(key);
            if (it == m_calls.end() || it->second.to != from)
                return true;
            auto fn = std::move(it->second.done);
            m_calls.erase(it);
            fn(true, rest);
            return true;
        }
        case 'g':
        {
            uint64_t cookie = 0, offset = 0;
            uint8_t part = 0;
            if (!r.u64(cookie) || !r.u8(part) || !r.u64(offset))
                return false;
            take_copy(key, cookie, part, offset, body.substr(8 + 8 + 1 + 8));
            return true;
        }
        default:
            return false;
    }
}

void sql_nodes::tick()
{
    if (m_stopped)
        return;
    m_links.tick();
    const int64_t now_ms = socketley::wall::now_ms();
    // One tick however long the loop was away (stream_cluster::tick says why).
    if (now_ms - m_last_tick_ms >= tick_ms)
    {
        // Away for half an election timeout: the followers may already be campaigning, and the log says why.
        if (m_last_tick_ms && now_ms - m_last_tick_ms >= 5 * tick_ms)
            LOG_WARN(("sql " + std::string(m_run.owner().get_name()) + ": raft's tick came " +
                      std::to_string(now_ms - m_last_tick_ms) + " ms after the last, not " + std::to_string(tick_ms))
                         .c_str());
        m_last_tick_ms = now_ms - m_last_tick_ms >= 2 * tick_ms ? now_ms : m_last_tick_ms + tick_ms;
        for (auto& [k, g] : m_groups)
            g->m_group.tick();
    }
    follow_preferred();
    if (!m_calls.empty())
        end_calls(false);
    if (!m_sending.empty())
        send_copies();
    for (auto& [k, g] : m_groups)
    {
        std::vector<std::function<void(bool)>> late;
        for (auto it = g->m_reads.begin(); it != g->m_reads.end();)
            if (it->second.until_ms <= now_ms)
            {
                late.push_back(std::move(it->second.done));
                it = g->m_reads.erase(it);
            }
            else
                ++it;
        for (auto& fn : late)
            fn(false);
    }
    for (auto& [k, g] : m_groups)
    {
        // A leader whose disk is full takes no commits: it hands the lead to a voter that holds every committed entry.
        const raft::node& c = g->m_group.core();
        if (!g->m_store || g->m_store->read_only().empty() || c.current_role() != raft::role::leader ||
            c.transferee() != raft::no_node || now_ms < g->m_hold_lead_ms)
            continue;
        for (const raft::node_id v : c.voters())
            if (v != c.id() && c.match_index(v) >= c.commit_index() && g->m_group.transfer_leadership(v))
            {
                g->m_hold_lead_ms = now_ms + handover_retry_ms;
                break;
            }
    }
    for (auto& [k, g] : m_groups)
    {
        if (!g->m_copying)
            continue;
        // A node elected while its store is behind hands the lead to a voter that has the database.
        if (g->m_group.core().current_role() == raft::role::leader && g->m_group.core().transferee() == raft::no_node)
            for (const raft::node_id v : g->m_group.core().voters())
                if (v != g->m_group.core().id() && g->m_group.transfer_leadership(v))
                    break;
        // Asked again when no leader was known, the leader refused, or the copy stalled.
        const auto c = m_copies.find(k);
        if (c != m_copies.end() && c->second.installing)
            continue;
        if (c == m_copies.end() ? now_ms - g->m_copy_asked_ms > copy_retry_ms : now_ms - c->second.moved_ms > copy_stall_ms)
            ask_copy(*g);
    }
    // Following: what this node has not read into its pages yet, told to the leader each tick while there is any.
    for (auto& [k, g] : m_groups)
    {
        const raft::node& c = g->m_group.core();
        if (!g->m_store || !g->m_group.is_open() || c.current_role() != raft::role::follower ||
            c.leader() == raft::no_node || now_ms - g->m_said_ms < tick_ms)
            continue;
        const uint64_t b = g->m_store->apply_backlog();
        if (!b && !g->m_said)
            continue;
        socketley::bytes::writer w;
        w.u64(k);
        w.u64(b);
        w.u64(g->m_store->wal_end());
        m_links.send(static_cast<uint32_t>(c.leader() - 1), 'A', w.take());
        g->m_said = b;
        g->m_said_ms = now_ms;
    }
    for (auto& [k, g] : m_groups)
        if (!g->m_led && g->m_lost_ms && now_ms - g->m_lost_ms > abandon_after_ms && g->m_store)
        {
            g->m_lost_ms = 0;
            g->m_store->abandon_pending("the database's leader changed while this commit was being replicated; "
                                        "whether it committed is not known");
        }
}

uint32_t sql_nodes::global_leader() const
{
    const auto it = m_groups.find(0);
    if (it == m_groups.end() || !it->second->m_group.is_open())
        return no_node;
    const raft::node_id l = it->second->m_group.core().leader();
    return l == raft::no_node ? no_node : static_cast<uint32_t>(l - 1);
}

uint32_t sql_nodes::leader_number(uint64_t key) const
{
    const auto it = m_groups.find(key);
    if (it == m_groups.end() || !it->second->m_group.is_open())
        return no_node;
    const raft::node_id l = it->second->m_group.core().leader();
    return l == raft::no_node || l - 1 >= m_nodes.nodes.size() ? no_node : static_cast<uint32_t>(l - 1);
}

void sql_nodes::pin_lead(uint64_t key, bool on)
{
    const auto it = m_groups.find(key);
    if (it == m_groups.end())
        return;
    uint32_t& pins = it->second->m_pins;
    pins = on ? pins + 1 : pins ? pins - 1 : 0;
}

uint32_t sql_nodes::settled_leader(uint64_t key) const
{
    const uint32_t l = leader_number(key);
    const auto it = m_groups.find(key);
    if (l == no_node || it == m_groups.end())
        return l;
    const uint32_t pref = it->second->m_pref != no_node ? it->second->m_pref : lead_node();
    const bool up = pref == self() || (pref != no_node && m_links.up(pref));
    return pref == no_node || pref == l || !up ? l : no_node;
}

void sql_nodes::call(uint32_t to, std::string payload, int64_t wait_ms, std::function<void(bool, std::string_view)> done)
{
    if (m_stopped || to >= m_nodes.nodes.size() || !m_links.up(to))
        return done(false, {});
    const uint64_t request = m_next_request++;
    socketley::bytes::writer w;
    w.u64(request);
    std::string body = w.take();
    body += payload;
    m_calls[request] = pending_call{to, socketley::wall::now_ms() + wait_ms, std::move(done)};
    if (!m_links.send(to, 'P', body))
    {
        auto fn = std::move(m_calls[request].done);
        m_calls.erase(request);
        fn(false, {});
    }
}

void sql_nodes::reply(uint32_t to, uint64_t request, std::string_view answer)
{
    socketley::bytes::writer w;
    w.u64(request);
    std::string body = w.take();
    body += answer;
    if (!m_links.send(to, 'p', body)) {}
}

void sql_nodes::end_calls(bool all)
{
    // Calls past their time, or to a node whose link is down, answered false; all of them when stopping.
    const int64_t now_ms = socketley::wall::now_ms();
    std::vector<std::function<void(bool, std::string_view)>> ended;
    for (auto it = m_calls.begin(); it != m_calls.end();)
        if (all || now_ms >= it->second.until_ms || !m_links.up(it->second.to))
        {
            ended.push_back(std::move(it->second.done));
            it = m_calls.erase(it);
        }
        else
            ++it;
    for (auto& fn : ended)
        fn(false, {});
}

void sql_nodes::follow_preferred()
{
    const uint32_t global = m_groups.count(0) ? global_leader() : m_preferred;
    const uint32_t self = m_nodes.self_node()->number;
    const int64_t now_ms = socketley::wall::now_ms();
    for (auto& [k, g] : m_groups)
    {
        const uint32_t pref = g->m_pref != no_node ? g->m_pref : global;
        // Not under a participant session running here: one begun on this lead would end with it.
        if (k == 0 || pref == no_node || pref == self || !m_links.up(pref) || g->m_copying || !g->m_group.is_open() ||
            g->m_pins)
            continue;
        const raft::node_id to = raft_id(pref);
        const raft::node& c = g->m_group.core();
        // Only to a node that holds every committed entry, so the hand-over takes a round trip or two and holds the
        // commits back no longer (a busy log is never matched to its last entry); none while the hold lasts.
        if (c.current_role() == raft::role::leader && c.transferee() == raft::no_node && c.is_voter(to) &&
            c.match_index(to) >= c.commit_index() && now_ms >= g->m_hold_lead_ms && g->m_group.transfer_leadership(to))
            g->m_hold_lead_ms = now_ms + handover_retry_ms;
    }
}

std::string sql_nodes::describe() const
{
    std::string out;
    for (const auto& [k, g] : m_groups)
    {
        if (!g->m_group.is_open())
            continue;
        const auto& c = g->m_group.core();
        const raft::node_id l = c.leader();
        out += g->m_name + "\t" + std::to_string(c.term()) + "\t" +
               (c.current_role() == raft::role::leader ? "leader" : "follower") + "\t" +
               (l == raft::no_node || l - 1 >= m_nodes.nodes.size() ? std::string("-") : m_nodes.nodes[l - 1].name) +
               "\t" + std::to_string(c.commit_index()) + "\t" + std::to_string(g->m_group.applied()) + "\n";
    }
    return out;
}

// ── a checkpoint copied ─────────────────────────────────────────────────────

void sql_nodes::ask_copy(sql_group& g)
{
    end_copy_in(g.m_key);
    g.m_copy_cookie = m_next_cookie++;
    g.m_copy_asked_ms = socketley::wall::now_ms();
    const raft::node_id l = g.m_group.is_open() ? g.m_group.core().leader() : raft::no_node;
    if (l == raft::no_node || l - 1 == m_nodes.self_node()->number)
        return;
    const std::string dir = std::filesystem::path(g.m_dir).parent_path().string();
    const int fd = ::open((dir + "/copy.data").c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0)
    {
        LOG_ERROR(("sql " + std::string(m_run.owner().get_name()) + ": " + dir + "/copy.data could not be made: " +
                   std::strerror(errno)).c_str());
        return;
    }
    copy_in& c = m_copies[g.m_key];
    c.cookie = g.m_copy_cookie;
    c.fd = fd;
    c.moved_ms = g.m_copy_asked_ms;
    socketley::bytes::writer w;
    w.u64(g.m_key);
    w.u64(g.m_copy_cookie);
    m_links.send(static_cast<uint32_t>(l - 1), 'G', w.take());
}

void sql_nodes::end_copy_in(uint64_t key)
{
    const auto c = m_copies.find(key);
    if (c == m_copies.end())
        return;
    if (c->second.fd >= 0)
        ::close(c->second.fd);
    m_copies.erase(c);
}

void sql_nodes::refuse_copy(uint32_t to, uint64_t key, uint64_t cookie, const std::string& why)
{
    socketley::bytes::writer w;
    w.u64(key);
    w.u64(cookie);
    w.u8(3);
    w.u64(0);
    std::string body = w.take();
    body += why;
    m_links.send(to, 'g', body);
}

void sql_nodes::serve_copy(uint32_t to, uint64_t key, uint64_t cookie)
{
    sql_group* g = group(key);
    if (!g || !g->leads() || !g->m_store)
        return refuse_copy(to, key, cookie, "node " + m_nodes.self + " does not lead it now");
    // A node copying refuses the lead, and a hand-over it refuses holds the writes back until it expires.
    g->m_hold_lead_ms = socketley::wall::now_ms() + copy_stall_ms;
    // A node asks again when its copy stalled: the one it asked for before ends here.
    for (auto it = m_sending.begin(); it != m_sending.end();)
        if (it->to == to && it->key == key)
        {
            ::close(it->fd);
            it->store->release_checkpoints();
            it = m_sending.erase(it);
        }
        else
            ++it;
    db::disk_store* st = g->m_store;
    // A checkpoint first, so the copy is fresh and none runs while its pages are read.
    st->checkpoint_after([this, alive = m_alive, to, key, cookie, st](bool ok) {
        if (!*alive)
            return;
        sql_group* g = group(key);
        if (!g || g->m_store != st)
            return refuse_copy(to, key, cookie, "the database closed on node " + m_nodes.self);
        if (!ok)
            return refuse_copy(to, key, cookie, "the checkpoint before it failed on node " + m_nodes.self);
        st->hold_checkpoints();
        copy_out c;
        c.to = to;
        c.key = key;
        c.cookie = cookie;
        c.store = st;
        std::string why;
        db::control ctl;
        const std::string dir = st->dir();
        if (!socketley::read_file(dir + "/control", c.control, {}, &why) || !db::decode_control(c.control, ctl, why))
        {
            st->release_checkpoints();
            return refuse_copy(to, key, cookie, dir + "/control on node " + m_nodes.self + ": " + why);
        }
        c.fd = ::open((dir + "/data").c_str(), O_RDONLY | O_CLOEXEC);
        struct stat stt{};
        if (c.fd < 0 || ::fstat(c.fd, &stt) != 0)
        {
            why = std::strerror(errno);
            if (c.fd >= 0)
                ::close(c.fd);
            st->release_checkpoints();
            return refuse_copy(to, key, cookie, dir + "/data on node " + m_nodes.self + ": " + why);
        }
        // The pages the checkpoint's file holds; free ones at its end may never have been written.
        c.size = std::min<uint64_t>(static_cast<uint64_t>(stt.st_size), uint64_t(ctl.file_pages) * db::page_size);
        LOG_INFO(("sql " + std::string(m_run.owner().get_name()) + ": database " + g->m_name +
                  ": copying its checkpoint at index " + std::to_string(ctl.at.lsn) + " (" + std::to_string(c.size) +
                  " bytes) to node " + m_nodes.nodes[to].name).c_str());
        m_sending.push_back(std::move(c));
        send_copies();
    });
}

void sql_nodes::send_copies()
{
    // Pieces while the link holds under this, so Raft's own frames to that node do not wait behind a whole file.
    constexpr size_t link_room = 8u << 20;
    std::string piece;
    for (auto it = m_sending.begin(); it != m_sending.end();)
    {
        copy_out& c = *it;
        sql_group* g = group(c.key);
        bool done = false, gone = !g || g->m_store != c.store || !m_links.up(c.to);
        while (!gone && !done && m_links.queued(c.to) < link_room)
        {
            socketley::bytes::writer w;
            w.u64(c.key);
            w.u64(c.cookie);
            if (c.offset < c.size)
            {
                const size_t n = static_cast<size_t>(std::min<uint64_t>(db::replicated_log::piece_bytes, c.size - c.offset));
                w.u8(0);
                w.u64(c.offset);
                piece = w.take();
                const size_t head = piece.size();
                piece.resize(head + n);
                const ssize_t got = ::pread(c.fd, piece.data() + head, n, static_cast<off_t>(c.offset));
                if (got != static_cast<ssize_t>(n))
                {
                    refuse_copy(c.to, c.key, c.cookie, "its page file could not be read on node " + m_nodes.self);
                    gone = true;
                    break;
                }
                m_links.send(c.to, 'g', piece);
                c.offset += n;
                continue;
            }
            w.u8(1);
            w.u64(0);
            piece = w.take();
            piece += c.control;
            m_links.send(c.to, 'g', piece);
            socketley::bytes::writer e;
            e.u64(c.key);
            e.u64(c.cookie);
            e.u8(2);
            e.u64(c.size);
            m_links.send(c.to, 'g', e.take());
            done = true;
        }
        if (!gone && !done)
        {
            ++it;
            continue;
        }
        ::close(c.fd);
        // A store that closed meanwhile holds nothing any more.
        if (g && g->m_store == c.store)
        {
            c.store->release_checkpoints();
            // The node installs the copy before it takes a lead.
            g->m_hold_lead_ms = socketley::wall::now_ms() + handover_retry_ms;
        }
        it = m_sending.erase(it);
    }
}

void sql_nodes::take_copy(uint64_t key, uint64_t cookie, uint8_t part, uint64_t offset, std::string_view bytes)
{
    sql_group* g = group(key);
    const auto it = m_copies.find(key);
    if (!g || !g->m_copying || cookie != g->m_copy_cookie || it == m_copies.end() || it->second.cookie != cookie ||
        it->second.installing)
        return;
    copy_in& c = it->second;
    const std::string who = "sql " + std::string(m_run.owner().get_name()) + ": database " + g->m_name;
    c.moved_ms = socketley::wall::now_ms();
    if (part == 3)
    {
        LOG_ERROR((who + " is behind its leader's checkpoint, which it could not copy now: " + std::string(bytes)).c_str());
        end_copy_in(key);
        return;
    }
    if (part == 0)
    {
        // A piece lost on a link that went down: the copy begins again.
        if (offset != c.offset)
            return ask_copy(*g);
        for (size_t at = 0; at < bytes.size();)
        {
            const ssize_t n = ::pwrite(c.fd, bytes.data() + at, bytes.size() - at, static_cast<off_t>(offset + at));
            if (n <= 0)
            {
                LOG_ERROR((who + ": its copy could not be written: " + std::strerror(errno)).c_str());
                end_copy_in(key);
                return;
            }
            at += static_cast<size_t>(n);
        }
        c.offset += bytes.size();
        // Written back as it comes, as the segment log's pieces: a journal commit (the raft log's fsync beside it) or the
        // last sync that met the whole copy dirty held the node's writes seconds.
        if (c.offset - c.written_back >= copy_writeback_piece)
        {
            const uint64_t len = c.offset - c.written_back;
            if (!m_run.fio().sync_range(c.fd, c.written_back, static_cast<uint32_t>(len), SYNC_FILE_RANGE_WRITE, [](int64_t) {}))
                ::sync_file_range(c.fd, static_cast<off64_t>(c.written_back), static_cast<off64_t>(len), SYNC_FILE_RANGE_WRITE);
            c.written_back = c.offset;
        }
        return;
    }
    if (part == 1)
    {
        c.control = std::string(bytes);
        return;
    }
    db::control ctl;
    std::string why;
    if (offset != c.offset || !db::decode_control(c.control, ctl, why))
        return ask_copy(*g);
    // Synced on the ring: a page file's sync under a busy disk held the loop seconds, and its raft groups elected anew.
    const int fd = std::exchange(c.fd, -1);
    auto synced = [this, alive = m_alive, fd, key, cookie, who, offset, lsn = ctl.at.lsn, control = std::move(c.control),
                   dir = std::filesystem::path(g->m_dir).parent_path().string()](int64_t r) mutable {
        ::close(fd);
        if (!*alive)
            return;
        const sql_group* now = group(key);
        if (!now || !now->m_copying || now->m_copy_cookie != cookie)
            return;
        if (r < 0)
        {
            LOG_ERROR((who + ": its copy could not be synced: " + std::strerror(static_cast<int>(-r))).c_str());
            return copy_installed(key, cookie, false);
        }
        LOG_INFO((who + ": copied its leader's checkpoint at index " + std::to_string(lsn) + " (" + std::to_string(offset) +
                  " bytes)").c_str());
        m_run.install_copy(key, dir, std::move(control), cookie);
    };
    // Listed until the install answers, so the tick does not ask for another copy into the file being put in place.
    c.installing = true;
    if (!m_run.fio().fsync(fd, true, synced))
        synced(::fdatasync(fd) == 0 ? 0 : -errno);
}

void sql_nodes::copy_installed(uint64_t key, uint64_t cookie, bool ok)
{
    // A failed one is asked for again by the tick, once its listing is gone.
    if (const auto c = m_copies.find(key); c != m_copies.end() && c->second.cookie == cookie)
        end_copy_in(key);
    sql_group* g = group(key);
    if (ok && g && g->m_copying && g->m_copy_cookie == cookie)
        g->m_copying = false;
}

}   // namespace socketley::sql
