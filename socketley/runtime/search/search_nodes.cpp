// A search runtime over several nodes (--nodes, plan 8.11 P4): every write task is an entry of one Raft log the nodes
// hold, proposed by the leader as the task is enqueued and run on each node only once a majority has it, in log order
// and under the same task uid, so a task that succeeded on the leader is on most nodes' disks and outlives any minority
// of them.  Every node answers searches from its own copy; a write sent to a follower is redirected to the leader (307).
// The nodes speak over HTTP: a POST /~raft a message, with the key the nodes file names.  The file is a storage
// cluster's: `self <name>`, `node <name> <url>` a node, `key <secret>`.
#include "search_run.h"

#include <charconv>

#include "../../shared/cluster/raft_codec.h"
#include "../../shared/crypto/mac.h"
#include "../../shared/http/http_url.h"
#include "../../shared/json/json_escape.h"
#include "../../shared/persist/read_file.h"
#include "../../shared/persist/replaced_file.h"
#include "../../shared/util/logging.h"
#include "../../shared/util/random_id.h"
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

}   // namespace

bool search_run::setup_cluster(std::string& why)
{
    const std::string file(m_owner.get_nodes_file());
    if (file.empty())
        return true;
    if (m_nshards > 1 || replica())
        return why = "--nodes is not served beside --shards or --replicate", false;
    std::string text;
    if (!read_whole_file(file, text))
        return why = "--nodes " + file + " cannot be read", false;
    auto c = std::make_unique<cluster_state>();
    std::map<std::string, std::string> nodes;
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
            c->self = std::string(w[1]);
        else if (w[0] == "node" && w.size() >= 3)
            nodes[std::string(w[1])] = std::string(w[2]);
        else if (w[0] == "key" && w.size() >= 2)
            c->key = std::string(w.back());
        else
            return why = "--nodes " + file + ": `" + std::string(line) + "` is not `self <name>`, `node <name> <url>` or "
                                                                       "`key <secret>`",
                   false;
    }
    if (c->self.empty() || !nodes.count(c->self) || c->key.size() < 16 || nodes.size() < 2)
        return why = "--nodes " + file + " must name this node (self), it and the others (node, two or more) and a key "
                                         "of 16 characters or more",
               false;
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
    // The Raft log beside the indexes, made the first time with every node a voter.
    const std::string dir = m_dir + "/raft";
    ::mkdir(dir.c_str(), 0700);
    st::recovery rec;
    if (!st::recover(dir, rec, why))
        return false;
    if (rec.segment.empty())
    {
        raft::persisted fresh;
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
    // A task the last run enqueued past what the log had committed is dropped: if a majority had it, it comes back.
    std::erase_if(m_tasks, [&](const std::unique_ptr<task>& t) {
        if (t->status != "enqueued" || t->uid <= c->applied_uid)
            return false;
        m_task_by_uid.erase(t->uid);
        return true;
    });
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
    return m_cluster && m_cluster->node->current_role() != raft::role::leader;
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
    std::string d = "{\"uid\":" + std::to_string(t.uid) + ",\"type\":" + jstr(t.type) + ",\"indexUid\":" + jstr(t.index_uid) +
                    ",\"primaryKey\":" + (t.primary_key ? jstr(*t.primary_key) : std::string("null")) +
                    ",\"received\":" + std::to_string(t.received) +
                    ",\"details\":" + (t.details.empty() ? std::string("{}") : t.details) + ",\"body\":" + jstr(t.body) + "}";
    const raft::proposal p = m_cluster->node->propose(std::move(d));
    if (p.status != raft::propose_status::ok)
        return false;
    t.held = true;
    t.raft_index = p.index;
    m_cluster->held[p.index] = t.uid;
    cluster_pump();
    return true;
}

void search_run::cluster_apply(const raft::ready& r)
{
    cluster_state& c = *m_cluster;
    bool moved = false;
    const json::json_policy policy{64, true, false, false};
    for (const raft::entry& e : r.committed)
    {
        if (e.index <= c.applied)
            continue;
        c.applied = e.index;
        moved = true;
        if (e.type != raft::entry_type::normal || e.data.empty())
            continue;
        jvalue v;
        if (!json::json_reader(e.data, policy).document(v))
            continue;
        const auto text = [&](const char* k) {
            const jvalue* x = value_at(v, k);
            return x && x->k == jvalue::kind::string ? std::optional<std::string>(x->s) : std::nullopt;
        };
        uint64_t uid = 0;
        if (const jvalue* u = value_at(v, "uid"))
            std::from_chars(u->s.data(), u->s.data() + u->s.size(), uid);
        c.applied_uid = std::max(c.applied_uid, uid);
        // What this node proposed at or before this entry and was not committed is lost: its leadership ended first.
        for (auto it = c.held.begin(); it != c.held.end() && it->first <= e.index;)
        {
            const auto t = m_task_by_uid.find(it->second);
            if (t != m_task_by_uid.end() && t->second->held && !(it->first == e.index && it->second == uid))
            {
                t->second->held = false;
                ++c.lost;
                finish(*t->second, {}, api_fail("internal", "The cluster's leader changed before the write was "
                                                            "committed; send it again.").json());
            }
            it = c.held.erase(it);
        }
        const auto have = m_task_by_uid.find(uid);
        if (have != m_task_by_uid.end() && have->second->raft_index == e.index)
        {
            // This node's own proposal, now on a majority: it runs.
            have->second->held = false;
            continue;
        }
        // Another node's task, or one this node holds under another entry: the log's is the task under that uid.
        task t;
        t.uid = uid;
        t.type = text("type").value_or("");
        t.index_uid = text("indexUid").value_or("");
        t.primary_key = text("primaryKey");
        t.body = text("body").value_or("");
        if (const jvalue* n = value_at(v, "received"))
            std::from_chars(n->s.data(), n->s.data() + n->s.size(), t.received);
        if (const jvalue* d = value_at(v, "details"); d && d->k == jvalue::kind::object)
            write_json(t.details, *d);
        t.raft_index = e.index;
        t.enqueued_ns = now_ns();
        if (have != m_task_by_uid.end())
        {
            *have->second = std::move(t);
            persist_task(*have->second);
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
            persist_task(ref);
        }
        m_next_task = std::max(m_next_task, uid + 1);
    }
    if (!moved)
        return;
    // Written after the records of the tasks it covers, on the same lane.
    const std::string path = m_dir + "/raft-applied";
    const std::string text = std::to_string(c.applied) + " " + std::to_string(c.applied_uid) + "\n";
    m_lane.submit(0, [path, text] { replace_file(path, text, durability::data_and_dir); }, [] {});
    schedule();
}

}   // namespace socketley::search
