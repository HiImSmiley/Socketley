// A search runtime over several nodes (--nodes, plan 8.11 P4): every write task is an entry of one Raft log the nodes
// hold, proposed by the leader as the task is enqueued and run on each node only once a majority has it, in log order
// and under the same task uid, so a task that succeeded on the leader is on most nodes' disks and outlives any minority
// of them. Every node answers searches from its own copy; a write sent to a follower is redirected to the leader (307).
// The nodes speak over HTTP: a POST /~raft a message, with the key the nodes file names. The file is a storage
// cluster's: `self <name>`, `node <name> <url>` a node, `key <secret>`.
#include "search_run.h"

#include <sys/stat.h>
#include <unistd.h>

#include <charconv>

#include "../../shared/cluster/raft_codec.h"
#include "../../shared/crypto/mac.h"
#include "../../shared/http/http_url.h"
#include "../../shared/json/json_escape.h"
#include "../../shared/persist/read_file.h"
#include "../../shared/persist/replaced_file.h"
#include "../../shared/util/logging.h"
#include "../../shared/util/random_id.h"
#include "../../shared/util/settings.h"
#include "search_cluster_entry.h"
#include "search_instance.h"
#include "search_json.h"

namespace socketley::search
{

namespace
{

namespace raft = socketley::raft;
namespace st = socketley::raft::storage;

constexpr size_t most_queued = 256;

// A node's id from its name, the same on every node; never zero.
raft::node_id id_of(std::string_view name)
{
    uint64_t h = 1469598103934665603ULL;
    for (const char c : name)
    {
        h ^= static_cast<unsigned char>(c);
        h *= 1099511628211ULL;
    }
    return h ? h : 1;
}

std::vector<std::string_view> words(std::string_view line)
{
    std::vector<std::string_view> out;
    size_t at = 0;
    while (at < line.size())
    {
        while (at < line.size() && (line[at] == ' ' || line[at] == '\t'))
            ++at;
        size_t end = at;
        while (end < line.size() && line[end] != ' ' && line[end] != '\t')
            ++end;
        if (end > at)
            out.push_back(line.substr(at, end - at));
        at = end;
    }
    return out;
}

struct nodes_file
{
    std::string self, key;
    std::map<std::string, std::string> nodes;
    bool join{false};
};

// The nodes file: `self <name>`, `node <name> <url>` a node, `key <secret>`, and `join` on a node that joins a cluster
// that runs (it starts with no vote until the leader adds it).
bool parse_nodes(const std::string& path, nodes_file& out, std::string& why)
{
    std::string text;
    if (!socketley::read_file(path, text))
        return why = "--nodes " + path + " cannot be read", false;
    for (size_t at = 0; at < text.size();)
    {
        const size_t nl = std::min(text.find('\n', at), text.size());
        std::string_view line = std::string_view(text).substr(at, nl - at);
        at = nl + 1;
        if (const size_t hash = line.find('#'); hash != std::string_view::npos)
            line = line.substr(0, hash);
        const auto w = words(line);
        if (w.empty())
            continue;
        if (w[0] == "self" && w.size() == 2)
            out.self = std::string(w[1]);
        else if (w[0] == "node" && w.size() >= 3)
            out.nodes[std::string(w[1])] = std::string(w[2]);
        else if (w[0] == "key" && w.size() >= 2)
            out.key = std::string(w.back());
        else if (w[0] == "join" && w.size() == 1)
            out.join = true;
        else
            return why = "--nodes " + path + ": `" + std::string(line) + "` is not `self <name>`, `node <name> <url>`, "
                                                                       "`key <secret>` or `join`",
                   false;
    }
    if (out.self.empty() || !out.nodes.count(out.self) || out.key.size() < 16 || out.nodes.size() < 2)
        return why = "--nodes " + path + " must name this node (self), it and the others (node, two or more) and a key "
                                         "of 16 characters or more",
               false;
    return true;
}

int64_t mtime_of(const std::string& path)
{
    struct stat st{};
    return ::stat(path.c_str(), &st) == 0 ? st.st_mtim.tv_sec * 1'000'000'000LL + st.st_mtim.tv_nsec : 0;
}

// Entries between two snapshots (SOCKETLEY_SEARCH_RAFT_COMPACT, 10000 unless set).
socketley::raft::index_t compact_every()
{
    static const auto n = socketley::settings::number<int64_t>("SOCKETLEY_SEARCH_RAFT_COMPACT").value_or(10000);
    return static_cast<socketley::raft::index_t>(std::max<int64_t>(n, 2));
}

}   // namespace

bool search_run::setup_cluster(std::string& why)
{
    const std::string file(m_owner.get_nodes_file());
    if (file.empty())
        return true;
    if (m_nshards > 1 || replica())
        return why = "--nodes is not served beside --shards or --replicate", false;
    nodes_file nf;
    if (!parse_nodes(file, nf, why))
        return false;
    auto c = std::make_unique<cluster_state>();
    c->self = nf.self;
    c->key = nf.key;
    const auto& nodes = nf.nodes;
    c->nodes_mtime = mtime_of(file);
    c->id = id_of(c->self);
    std::vector<raft::node_id> voters;
    for (const auto& [name, url] : nodes)
    {
        voters.push_back(id_of(name));
        if (name == c->self)
            continue;
        cluster_peer p;
        p.name = name;
        p.url = url;
        p.id = id_of(name);
        socketley::http_target t;
        if (!socketley::parse_http_url(url, t, why))
            return why = "--nodes " + file + ": " + name + ": " + why, false;
        p.peer = std::make_unique<socketley::http_peer>(m_loop, m_io, m_lane, t, std::string{},
                                                        "search " + std::string(m_owner.get_name()) + ": node " + name);
        c->peers.push_back(std::move(p));
    }
    std::sort(voters.begin(), voters.end());
    c->wanted = voters;
    // The Raft log beside the indexes, made the first time with every node a voter, or none where this node joins a
    // cluster that runs and waits for its leader to add it.
    const std::string dir = m_dir + "/raft";
    ::mkdir(dir.c_str(), 0700);
    st::recovery rec;
    if (!st::recover(dir, rec, why))
        return false;
    if (rec.segment.empty())
    {
        raft::persisted fresh;
        if (!nf.join)
            fresh.snap.voters = voters;
        if (!st::initialize(dir, fresh, why) || !st::recover(dir, rec, why))
            return false;
    }
    raft::options o;
    o.id = c->id;
    o.election_ticks = 10;
    o.heartbeat_ticks = 1;
    o.max_append_entries = 4;
    o.seed = socketley::random_u64();
    const raft::snapshot stored = rec.state.snap;
    c->node = std::make_unique<raft::node>(o, std::move(rec.state));
    if (!c->wal.open(m_loop, dir, rec, why))
        return false;
    // How far this node had run the log: an entry at or before it is a task it holds already.
    std::string kept;
    if (read_whole_file(m_dir + "/raft-applied", kept))
    {
        const size_t sp = kept.find(' ');
        std::from_chars(kept.data(), kept.data() + kept.size(), c->applied);
        if (sp != std::string::npos)
            std::from_chars(kept.data() + sp + 1, kept.data() + kept.size(), c->applied_uid);
    }
    // A snapshot in the log past what this node had run: its install was cut off (the worker killed during the
    // copy), so the indexes lack what it stands for, and nothing in the log brings it again -- installed anew.
    if (stored.index > c->applied)
        c->restore_pending = stored;
    // A task the last run enqueued past what the log had committed is dropped: if a majority had it, it comes back.
    std::erase_if(m_tasks, [&](const std::unique_ptr<task>& t) {
        if (t->status != "enqueued" || t->uid <= c->applied_uid)
            return false;
        m_task_by_uid.erase(t->uid);
        return true;
    });
    tasks_moved();
    m_next_task = c->applied_uid + 1;
    for (const auto& t : m_tasks)
        m_next_task = std::max(m_next_task, t->uid + 1);
    m_cluster = std::move(c);
    cluster_tick();
    return true;
}

void search_run::stop_cluster()
{
    if (!m_cluster)
        return;
    for (auto& p : m_cluster->peers)
        if (p.peer)
            p.peer->stop();
    if (m_cluster->tick_armed)
        m_loop.submit_timeout_remove(&m_cluster->tick_req);
    m_cluster_wal_token = m_cluster->wal.retire();
}

bool search_run::cluster_follower() const
{
    // A leader still installing a snapshot writes nothing either: its indexes lack what its log stands for.
    return m_cluster && (m_cluster->node->current_role() != raft::role::leader || m_cluster->restoring ||
                         m_cluster->restore_pending);
}

std::string search_run::cluster_leader_url() const
{
    if (!m_cluster)
        return {};
    const raft::node_id l = m_cluster->node->leader();
    for (const auto& p : m_cluster->peers)
        if (p.id == l)
            return p.url;
    return {};
}

void search_run::cluster_tick()
{
    if (!m_cluster || m_stopped)
        return;
    m_cluster->node->tick();
    cluster_pump();
    // Every five seconds: the nodes file read again, the log compacted, a finished copy's held entries run.
    if (++m_cluster->ticks % 50 == 0)
    {
        cluster_membership();
        cluster_compact();
    }
    if (m_cluster->restore_idle_wait)
        cluster_restored();
    if (m_cluster->restore_pending && !m_cluster->restoring && !cluster_leader_url().empty())
    {
        raft::snapshot s = std::move(*m_cluster->restore_pending);
        m_cluster->restore_pending.reset();
        cluster_restore(s);
    }
    // It leads without the indexes its own log stands for (an install waiting, or one whose copy is still coming in):
    // the voter furthest along leads, and this one copies from it.
    raft::node& rn = *m_cluster->node;
    if ((m_cluster->restore_pending || m_cluster->restoring) && rn.current_role() == raft::role::leader &&
        rn.transferee() == raft::no_node)
    {
        raft::node_id best = raft::no_node;
        for (const raft::node_id other : rn.voters())
            if (other != m_cluster->id && (best == raft::no_node || rn.match_index(other) > rn.match_index(best)))
                best = other;
        if (best != raft::no_node)
            rn.transfer_leadership(best);
    }
    for (auto& p : m_cluster->peers)
        if (p.peer && !p.out.empty())
            p.peer->tick(std::chrono::steady_clock::now());
    m_cluster->tick_req = io_request{};
    m_cluster->tick_req.owner = this;
    m_cluster->tick_req.type = op_timeout;
    m_cluster->tick_ts = {0, 100'000'000};
    m_cluster->tick_armed = m_loop.submit_timeout(&m_cluster->tick_ts, &m_cluster->tick_req);
}

void search_run::cluster_pump()
{
    cluster_state& c = *m_cluster;
    if (m_stopped || c.wal.busy() || c.wal.failed() || !c.node->has_ready())
        return;
    c.pending = c.node->take_ready();
    if (c.pending.soft)
    {
        const raft::soft_state& s = *c.pending.soft;
        if (s.role != c.soft.role || s.leader != c.soft.leader)
            LOG_INFO(("search " + std::string(m_owner.get_name()) + ": term " + std::to_string(s.term) + ", " +
                      (s.role == raft::role::leader ? std::string("this node leads")
                       : s.leader                   ? "led by " + cluster_leader_url()
                                                    : std::string("no leader known")))
                         .c_str());
        c.soft = s;
    }
    if (c.wal.persist(c.pending, *c.node, [this](bool ok) { cluster_after_persist(ok); }))
        return;
    if (c.wal.failed())
    {
        LOG_ERROR(("search " + std::string(m_owner.get_name()) + ": the Raft log cannot be written: " + c.wal.error()).c_str());
        return;
    }
    cluster_after_persist(true);
}

void search_run::cluster_after_persist(bool ok)
{
    if (!m_cluster || m_stopped)
        return;
    cluster_state& c = *m_cluster;
    if (!ok)
    {
        LOG_ERROR(("search " + std::string(m_owner.get_name()) + ": the Raft log cannot be written: " + c.wal.error()).c_str());
        return;
    }
    for (const raft::message& m : c.pending.messages)
        cluster_send(m);
    cluster_apply(c.pending);
    cluster_drop_lost();
    c.pending = raft::ready{};
    cluster_pump();
}

void search_run::cluster_send(const raft::message& m)
{
    for (auto& p : m_cluster->peers)
        if (p.id == m.to)
        {
            // A peer that does not take its messages loses the oldest: Raft sends again what matters.
            if (p.out.size() >= most_queued)
            {
                p.out.pop_front();
                ++m_cluster->dropped;
            }
            p.out.push_back(raft::wire::encode(m));
            cluster_flush(p);
            return;
        }
}

void search_run::cluster_flush(cluster_peer& p)
{
    if (p.sending || p.out.empty() || !p.peer)
        return;
    std::string body = std::move(p.out.front());
    p.out.pop_front();
    const socketley::http_target& t = p.peer->target();
    socketley::http_request rq;
    rq.head = "POST /~raft HTTP/1.1\r\nHost: " + t.authority() + "\r\nAuthorization: Bearer " + m_cluster->key +
              "\r\nContent-Type: application/octet-stream\r\nContent-Length: " + std::to_string(body.size()) +
              "\r\nConnection: keep-alive\r\nUser-Agent: socketley-search\r\n\r\n";
    rq.body = std::move(body);
    rq.answer_secs = 5;
    p.sending = true;
    ++m_cluster->sent;
    const raft::node_id id = p.id;
    p.peer->exchange(std::move(rq), [this, alive = m_alive, id](socketley::http_answer) {
        if (!*alive || !m_cluster)
            return;
        for (auto& q : m_cluster->peers)
            if (q.id == id)
            {
                q.sending = false;
                cluster_flush(q);
            }
    });
}

search_run::response search_run::cluster_receive(const request& r)
{
    response out;
    std::string_view token = r.authorization;
    if (token.rfind("Bearer ", 0) == 0)
        token.remove_prefix(7);
    if (!m_cluster || token.empty() || !socketley::crypto::secure_equal(m_cluster->key, token))
    {
        out.status = 403;
        out.body = api_fail("invalid_api_key", "The provided API key is invalid.").json();
        return out;
    }
    raft::wire::frame f;
    std::string why;
    if (!raft::wire::decode(r.body, f, &why) || f.kind != raft::wire::kind::message || f.msg.to != m_cluster->id)
    {
        out.status = 400;
        out.body = api_fail("bad_request", "Not a Raft message for this node: " + why).json();
        return out;
    }
    ++m_cluster->received;
    m_cluster->node->step(f.msg);
    cluster_pump();
    out.status = 204;
    return out;
}

bool search_run::cluster_propose(task& t)
{
    cluster_entry e;
    e.uid = t.uid;
    e.type = t.type;
    e.index_uid = t.index_uid;
    e.primary_key = t.primary_key;
    e.received = t.received;
    e.details = t.details;
    e.body = t.body;
    const raft::proposal p = m_cluster->node->propose(cluster_entry_json(e));
    if (p.status != raft::propose_status::ok)
        return false;
    t.held = true;
    t.raft_index = p.index;
    m_cluster->held[p.index] = {t.uid, p.term};
    cluster_pump();
    return true;
}

void search_run::cluster_drop_lost()
{
    // A proposal whose index ran as another entry, or whose entry a new leader's log replaced, waits for a commit that
    // cannot come: its task fails now, as one a later entry passed does.
    cluster_state& c = *m_cluster;
    // A snapshot's copy coming in decides them once it has run: the copy's own tasks take their place.
    if (c.restoring || c.restore_pending)
        return;
    for (auto it = c.held.begin(); it != c.held.end();)
    {
        const auto term = c.node->term_at(it->first);
        if (it->first > c.applied && term && *term == it->second.term)
        {
            ++it;
            continue;
        }
        if (const auto t = m_task_by_uid.find(it->second.uid); t != m_task_by_uid.end() && t->second->held)
        {
            t->second->held = false;
            ++c.lost;
            finish(*t->second, {}, api_fail("internal", "The cluster's leader changed before the write was "
                                                        "committed; send it again.").json());
            commit_ended(it->second.uid, true);
        }
        it = c.held.erase(it);
    }
}

void search_run::cluster_apply(const raft::ready& r)
{
    cluster_state& c = *m_cluster;
    if (r.restore)
        cluster_restore(*r.restore);
    bool moved = false;
    for (const raft::entry& e : r.committed)
    {
        if (e.index <= c.applied)
            continue;
        // While a snapshot's copy comes in, or waits for a leader to come from, what follows it waits.
        if (c.restoring || c.restore_pending)
        {
            c.held_back.push_back(e);
            continue;
        }
        cluster_apply_entry(e);
        moved = true;
    }
    if (!moved)
        return;
    // Written after the records of the tasks it covers, on the same lane.
    save_raft_applied();
    schedule();
}

void search_run::save_raft_applied()
{
    // How far this node ran the log reaches the disk only after what it stands for: behind each task's synced line on
    // the same lane under --fsync always, and under interval and never only once its tasks have ended and the syncs
    // after them are in (the interval's tick, or the stop), so a power cut leaves an older position, never a newer one.
    cluster_state& c = *m_cluster;
    if (m_owner.fsync_mode() == socketley::persist::sync_mode::always)
    {
        write_raft_applied(c.applied, c.applied_uid, false);
        return;
    }
    if (!c.applied_due.empty() && c.applied_due.back().second == c.applied_uid)
        c.applied_due.back().first = c.applied;
    else
        c.applied_due.push_back({c.applied, c.applied_uid});
}

void search_run::write_raft_applied(uint64_t applied, uint64_t applied_uid, bool now)
{
    const std::string path = m_dir + "/raft-applied";
    const std::string text = std::to_string(applied) + " " + std::to_string(applied_uid) + "\n";
    const auto write = [fd = m_log_fd, path, text] {
        if (fd >= 0 && ::fdatasync(fd) < 0)
            return;
        replace_file(path, text, durability::data_and_dir);
    };
    if (now)
        write();
    else
        m_log_lane.submit(0, write, [] {});
}

bool search_run::raft_applied_ready(std::pair<uint64_t, uint64_t>& at)
{
    if (!m_cluster)
        return false;
    const uint64_t ended = tasks_ended();
    bool any = false;
    auto& due = m_cluster->applied_due;
    while (!due.empty() && due.front().second <= ended)
    {
        at = due.front();
        due.pop_front();
        any = true;
    }
    return any;
}

void search_run::save_raft_applied_synced()
{
    std::pair<uint64_t, uint64_t> at;
    if (m_owner.fsync_mode() != socketley::persist::sync_mode::interval || !raft_applied_ready(at))
        return;
    struct pending
    {
        size_t left = 1;
        bool ok = true;
    };
    auto p = std::make_shared<pending>();
    auto done = [this, p, at, alive = m_alive] {
        if (--p->left || !*alive || !m_cluster)
            return;
        // A sync that failed leaves the position where it was; it is due again with the next tick.
        if (!p->ok)
            m_cluster->applied_due.push_front(at);
        else
            write_raft_applied(at.first, at.second, false);
    };
    for (auto& [uid, ix] : m_indexes)
        if (ix->journal)
        {
            ++p->left;
            ix->journal->when_durable([p, done](bool ok) {
                p->ok = p->ok && ok;
                done();
            });
        }
    done();
}

void search_run::save_raft_applied_at_stop()
{
    std::pair<uint64_t, uint64_t> at;
    // On the lane, which the stop lets finish: behind every task line still to be written.
    if (m_owner.fsync_mode() != socketley::persist::sync_mode::always && raft_applied_ready(at))
        write_raft_applied(at.first, at.second, false);
}

void search_run::cluster_apply_entry(const raft::entry& e)
{
    cluster_state& c = *m_cluster;
    c.applied = std::max(c.applied, e.index);
    if (e.type != raft::entry_type::normal || e.data.empty())
        return;
    cluster_entry ce;
    if (!read_cluster_entry(e.data, ce))
        return;
    // The API keys, as the leader holds them after a change: taken now, written on the lane ahead of raft-applied.
    if (ce.keys)
    {
        take_api_keys(*ce.keys);
        m_log_lane.submit(0, [path = m_dir + "/keys.json", text = *ce.keys] {
            replace_file(path, text, durability::data_and_dir);
        }, [] {});
        return;
    }
    if (ce.meta)
    {
        take_meta(*ce.meta);
        return;
    }
    const uint64_t uid = ce.uid;
    // A task a snapshot's copy already holds is not run again.
    const auto have = m_task_by_uid.find(uid);
    if (uid <= c.applied_uid && !(have != m_task_by_uid.end() && have->second->raft_index == e.index))
        return;
    c.applied_uid = std::max(c.applied_uid, uid);
    // What this node proposed at or before this entry and was not committed is lost: its leadership ended first.
    for (auto it = c.held.begin(); it != c.held.end() && it->first <= e.index;)
    {
        const auto t = m_task_by_uid.find(it->second.uid);
        if (t != m_task_by_uid.end() && t->second->held && !(it->first == e.index && it->second.uid == uid))
        {
            t->second->held = false;
            ++c.lost;
            finish(*t->second, {}, api_fail("internal", "The cluster's leader changed before the write was "
                                                        "committed; send it again.").json());
            commit_ended(it->second.uid, true);
        }
        it = c.held.erase(it);
    }
    if (have != m_task_by_uid.end() && have->second->raft_index == e.index)
    {
        // This node's own proposal, now on a majority: it runs, and its client is answered.
        have->second->held = false;
        commit_ended(uid, false);
        return;
    }
    // Another node's task, or one this node holds under another entry: the log's is the task under that uid.
    task t;
    t.uid = uid;
    t.type = std::move(ce.type);
    t.index_uid = std::move(ce.index_uid);
    t.primary_key = std::move(ce.primary_key);
    t.body = std::move(ce.body);
    t.received = ce.received;
    t.details = std::move(ce.details);
    t.raft_index = e.index;
    cluster_take(std::move(t));
}

void search_run::cluster_take(task&& t)
{
    // A task of the cluster's under the uid the log gave it, to run here: in the list in its place, or over the one
    // this node holds under that uid.
    const uint64_t uid = t.uid;
    t.enqueued_ns = now_ns();
    if (const auto have = m_task_by_uid.find(uid); have != m_task_by_uid.end())
    {
        // A proposal of this node's still waiting under that uid lost its entry to another.
        if (have->second->held)
            commit_ended(uid, true);
        *have->second = std::move(t);
        persist_task(*have->second);
        tasks_moved();
    }
    else
    {
        auto owned = std::make_unique<task>(std::move(t));
        task& ref = *owned;
        // Kept ascending by uid, as the list is everywhere.
        auto at = std::upper_bound(m_tasks.begin(), m_tasks.end(), ref.uid,
                                   [](uint64_t u, const std::unique_ptr<task>& x) { return u < x->uid; });
        m_task_by_uid[ref.uid] = &ref;
        m_tasks.insert(at, std::move(owned));
        tasks_moved();
        persist_task(ref);
    }
    m_next_task = std::max(m_next_task, uid + 1);
}

void search_run::cluster_compact()
{
    // The log kept short: a snapshot every so many entries names the last task in it and the keys; a node that needs
    // what came before copies the indexes from its leader.
    cluster_state& c = *m_cluster;
    if (c.restoring || c.applied < c.snap_index + compact_every())
        return;
    std::string data = "{\"uid\":" + std::to_string(c.applied_uid) + ",\"keys\":" + jstr(keys_json()) +
                       ",\"meta\":" + jstr(meta_json(false)) + "}";
    if (c.node->compact(c.applied, std::move(data)))
    {
        c.snap_index = c.applied;
        ++c.snapshots;
        cluster_pump();
    }
}

void search_run::cluster_restore(const raft::snapshot& snap)
{
    // A snapshot from the leader: its keys taken, then what its entries wrote fetched over /~replicate -- the writes
    // after the last task this node ran, or a copy of every index where those cannot be sent (nothing applied here, a
    // task since deleted) -- with the entries after it held until that has run.
    cluster_state& c = *m_cluster;
    jvalue v;
    uint64_t upto = 0;
    if (json::json_reader(snap.data, json::json_policy{16, true, false, false}).document(v))
    {
        if (const jvalue* keys = value_at(v, "keys"); keys && keys->k == jvalue::kind::string)
        {
            take_api_keys(keys->s);
            m_log_lane.submit(0, [path = m_dir + "/keys.json", text = keys->s] {
                replace_file(path, text, durability::data_and_dir);
            }, [] {});
        }
        if (const jvalue* meta = value_at(v, "meta"); meta && meta->k == jvalue::kind::string)
            take_meta(meta->s);
        if (const jvalue* u = value_at(v, "uid"); u && u->k == jvalue::kind::number)
            std::from_chars(u->s.data(), u->s.data() + u->s.size(), upto);
    }
    const std::string leader = cluster_leader_url();
    if (leader.empty() || c.restoring)
    {
        // Kept for when a leader is known, or the copy in flight has ended, rather than taken as installed.
        if (!c.restore_pending || c.restore_pending->index < snap.index)
            c.restore_pending = snap;
        return;
    }
    // A snapshot kept from before is this one's or older: this install covers it.
    if (c.restore_pending && c.restore_pending->index <= snap.index)
        c.restore_pending.reset();
    c.applied = std::max(c.applied, snap.index);
    c.snap_index = snap.index;
    c.restoring = true;
    c.restore_upto = std::max(upto, c.applied_uid);
    c.restore_copy = false;
    c.restore_since = c.applied_uid;
    c.restore_taken = 0;
    ++c.restores;
    LOG_INFO(("search " + std::string(m_owner.get_name()) + ": installing a snapshot at " + std::to_string(snap.index) +
              " (task " + std::to_string(c.restore_upto) + "), the writes after task " + std::to_string(c.applied_uid) +
              " taken from " + leader).c_str());
    stop_replica();
    {
        std::lock_guard lk(m_replica_mu);
        m_replica_source.clear();
    }
    m_replica_seq = c.applied_uid;
    m_replica_stop = false;
    m_replica = std::thread([this, leader, key = c.key, until = c.restore_upto] { replica_main(leader, {}, key, until); });
}

void search_run::cluster_restored()
{
    cluster_state& c = *m_cluster;
    if (!c.restoring)
        return;
    // Once the copy's own tasks have run, the entries held run after it -- a proposal of this node's waits for its
    // entry among them.
    for (size_t at = open_from(); at < m_tasks.size(); ++at)
        if (const auto& t = m_tasks[at]; (t->status == "enqueued" && !t->held) || t->status == "processing")
        {
            c.restore_idle_wait = true;
            return;
        }
    c.restore_idle_wait = false;
    c.restoring = false;
    c.applied_uid = std::max(c.applied_uid, c.restore_uid);
    // A copy's tasks took this node's own uids, not the log's: one this node proposes comes after the log's last.
    m_next_task = std::max(m_next_task, c.applied_uid + 1);
    std::vector<raft::entry> held = std::move(c.held_back);
    c.held_back.clear();
    // A newer snapshot came meanwhile: what it covers is its install's, and what follows it waits for that install.
    if (c.restore_pending)
    {
        for (raft::entry& e : held)
            if (e.index > c.restore_pending->index)
                c.held_back.push_back(std::move(e));
        held.clear();
    }
    for (const raft::entry& e : held)
        cluster_apply_entry(e);
    // Where the node stands now, as after entries run: a restart asks from here, not from before the snapshot.
    save_raft_applied();
    LOG_INFO(("search " + std::string(m_owner.get_name()) + ": the snapshot is in, " +
              (c.restore_copy ? std::string("by a copy of every index")
                              : "by the " + std::to_string(c.restore_taken) + " writes after task " +
                                    std::to_string(c.restore_since)) +
              "; " + std::to_string(held.size()) + " entries after it run").c_str());
    schedule();
}

void search_run::cluster_membership()
{
    // The nodes file read again when it changed: its nodes the ones this node speaks with, and on the leader the
    // members made what it names, one node added or removed at a time.
    cluster_state& c = *m_cluster;
    const std::string file(m_owner.get_nodes_file());
    if (const int64_t mt = mtime_of(file); mt != c.nodes_mtime)
    {
        nodes_file nf;
        std::string why;
        if (!parse_nodes(file, nf, why) || nf.self != c.self)
            LOG_WARN(("search " + std::string(m_owner.get_name()) + ": " + (why.empty() ? "--nodes names another self" : why) +
                      "; the nodes read before are kept").c_str());
        else
        {
            c.nodes_mtime = mt;
            c.key = nf.key;
            c.wanted.clear();
            std::vector<cluster_peer> kept;
            for (const auto& [name, url] : nf.nodes)
            {
                c.wanted.push_back(id_of(name));
                if (name == c.self)
                    continue;
                auto old = std::find_if(c.peers.begin(), c.peers.end(), [&](const cluster_peer& p) { return p.name == name; });
                if (old != c.peers.end() && old->url == url)
                {
                    kept.push_back(std::move(*old));
                    continue;
                }
                cluster_peer p;
                p.name = name;
                p.url = url;
                p.id = id_of(name);
                socketley::http_target t;
                std::string w2;
                if (!socketley::parse_http_url(url, t, w2))
                    continue;
                p.peer = std::make_unique<socketley::http_peer>(m_loop, m_io, m_lane, t, std::string{},
                                                                "search " + std::string(m_owner.get_name()) + ": node " + name);
                kept.push_back(std::move(p));
            }
            for (auto& p : c.peers)
                if (p.peer && std::none_of(kept.begin(), kept.end(), [&](const cluster_peer& k) { return k.name == p.name; }))
                    p.peer->stop();
            c.peers = std::move(kept);
            std::sort(c.wanted.begin(), c.wanted.end());
        }
    }
    if (c.node->current_role() != raft::role::leader)
        return;
    std::vector<raft::node_id> now = c.node->voters();
    for (const raft::node_id id : c.node->learners())
        now.push_back(id);
    for (const raft::node_id id : c.wanted)
        if (std::find(now.begin(), now.end(), id) == now.end())
        {
            c.node->propose_add(id);
            cluster_pump();
            return;
        }
    for (const raft::node_id id : now)
        if (std::find(c.wanted.begin(), c.wanted.end(), id) == c.wanted.end())
        {
            if (id == c.id)
            {
                // The leader itself is to go: another leads first, which then removes it.
                for (const raft::node_id other : c.node->voters())
                    if (other != c.id && c.node->transfer_leadership(other))
                        break;
            }
            else
                c.node->propose_remove(id);
            cluster_pump();
            return;
        }
}

void search_run::cluster_keys_changed()
{
    // The leader's keys as a log entry, which every node writes to its keys.json.
    if (!m_cluster || cluster_follower() || m_cluster_local)
        return;
    cluster_entry e;
    e.keys = keys_json();
    m_cluster->node->propose(cluster_entry_json(e));
    cluster_pump();
}

}   // namespace socketley::search
