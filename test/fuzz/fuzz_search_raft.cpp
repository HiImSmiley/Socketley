// Fuzz target: what a search cluster's node (--nodes, runtime/search/search_nodes.cpp) takes over POST /~raft -- a
// Raft message in the daemon's wire codec, stepped into the node's core -- and the log entries it then runs as tasks
// (runtime/search/search_cluster_entry.h).
//
// Three nodes in memory, their messages carried by the input's script.  Each op is one byte:
//   0  every node ticks            1  the messages in flight are delivered     2  some are dropped
//   3  the leader proposes a task whose fields are the next bytes
//   4  the next bytes (a length, then that many) are a /~raft body for node 1: decoded and, where it is a message for
//      it, stepped, as cluster_receive does once the key matched (a node with the key may still be wrong or old)
//   5  the next bytes are a committed entry's data, read as a node reads one
//   6  the leader enqueues a task as search_run::enqueue does: its uid the next one the leader's applied entries leave,
//      raised by leader_next_uid past the entries it took over and has not applied
//
// Properties checked, beyond "did it crash":
//   * a node's committed entries never change: an index committed once holds the same term and data at every later
//     look, on that node, whatever was injected into it;
//   * without injected frames, two nodes never commit different entries at one index;
//   * a task the leader proposed is read back from its committed entry as it was written;
//   * an entry's data that reads holds a task or keys, and never both;
//   * without injected frames, two committed tasks the leaders enqueued never carry one uid (a new leader that named
//     tasks before applying its predecessor's entries gave out their uids again).
//
// WHAT THIS TARGET DOES NOT COVER: the key check in front (secure_equal), the write-ahead log on disk, the index copy
// a snapshot starts (/~replicate), and the codec alone (fuzz_raft_msg).

#include "fuzz_common.h"
#include "runtime/search/search_cluster_entry.h"
#include "shared/cluster/raft.h"
#include "shared/cluster/raft_codec.h"

#include <map>
#include <memory>
#include <string>
#include <vector>

namespace
{

namespace raft = socketley::raft;
namespace wire = socketley::raft::wire;
using socketley::search::cluster_entry;

struct cursor
{
    const uint8_t* p;
    size_t n;
    bool more() const { return n > 0; }
    uint8_t byte()
    {
        if (!n)
            return 0;
        --n;
        return *p++;
    }
    std::string bytes(size_t k)
    {
        k = std::min(k, n);
        std::string s(reinterpret_cast<const char*>(p), k);
        p += k;
        n -= k;
        return s;
    }
};

struct cluster
{
    std::vector<std::unique_ptr<raft::node>> nodes;
    std::vector<raft::message> flight;
    // Per node, index -> (term, data) as it committed.
    std::vector<std::map<raft::index_t, std::pair<raft::term_t, std::string>>> committed{3};
    std::map<std::string, cluster_entry> proposed;
    bool forged{false};
    // Per node, the next task uid its applied entries leave, as search_run's m_next_task, and what it applied through.
    std::vector<uint64_t> next_task = std::vector<uint64_t>(3, 1);
    std::vector<raft::index_t> applied = std::vector<raft::index_t>(3, 0);
    // The entries op 6 enqueued, and per node the uid of each such entry it committed, by index.
    std::map<std::string, uint64_t> enqueued;
    std::vector<std::map<uint64_t, raft::index_t>> uid_at{3};

    cluster()
    {
        for (raft::node_id id = 1; id <= 3; ++id)
        {
            raft::options o;
            o.id = id;
            o.seed = id;
            raft::persisted p;
            p.snap.voters = {1, 2, 3};
            nodes.push_back(std::make_unique<raft::node>(o, std::move(p)));
        }
    }

    void settle()
    {
        for (size_t k = 0; k < nodes.size(); ++k)
            while (nodes[k]->has_ready())
            {
                raft::ready r = nodes[k]->take_ready();
                for (raft::message& m : r.messages)
                    flight.push_back(std::move(m));
                for (const raft::entry& e : r.committed)
                {
                    applied[k] = std::max(applied[k], e.index);
                    if (const auto q = enqueued.find(e.data); q != enqueued.end())
                    {
                        next_task[k] = std::max(next_task[k], q->second + 1);
                        const auto [u, fresh] = uid_at[k].try_emplace(q->second, e.index);
                        if (!forged)
                            FUZZ_CHECK(fresh || u->second == e.index, "two committed tasks never carry one uid");
                    }
                    auto [it, made] = committed[k].try_emplace(e.index, e.term, e.data);
                    FUZZ_CHECK(it->second.first == e.term && it->second.second == e.data,
                               "an index a node committed keeps its entry");
                    if (!forged)
                        for (size_t o = 0; o < nodes.size(); ++o)
                            if (const auto c = committed[o].find(e.index); o != k && c != committed[o].end())
                                FUZZ_CHECK(c->second.first == e.term && c->second.second == e.data,
                                           "two nodes never commit different entries at one index");
                    if (e.type != raft::entry_type::normal || e.data.empty())
                        continue;
                    cluster_entry got;
                    if (const auto w = proposed.find(e.data); w != proposed.end())
                    {
                        FUZZ_CHECK(socketley::search::read_cluster_entry(e.data, got), "a proposed task reads back");
                        const cluster_entry& want = w->second;
                        FUZZ_CHECK(got.uid == want.uid && got.type == want.type && got.index_uid == want.index_uid &&
                                       got.primary_key == want.primary_key && got.received == want.received &&
                                       got.body == want.body && !got.keys,
                                   "a proposed task reads back as it was written");
                    }
                }
            }
    }

    void deliver()
    {
        std::vector<raft::message> now;
        now.swap(flight);
        for (const raft::message& m : now)
            if (m.to >= 1 && m.to <= 3)
                nodes[m.to - 1]->step(m);
    }

    raft::node* leader()
    {
        for (auto& n : nodes)
            if (n->current_role() == raft::role::leader)
                return n.get();
        return nullptr;
    }
    size_t slot_of(const raft::node* n) const
    {
        for (size_t k = 0; k < nodes.size(); ++k)
            if (nodes[k].get() == n)
                return k;
        return 0;
    }
};

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    fuzz::set_current(data, size);
    cursor in{fuzz::never_null(data), size};
    cluster c;
    size_t ops = 0;
    while (in.more() && ++ops < 4096)
    {
        switch (in.byte() % 7)
        {
        case 0:
            for (auto& n : c.nodes)
                n->tick();
            break;
        case 1:
            c.deliver();
            break;
        case 2:
        {
            const uint8_t keep = in.byte();
            std::vector<raft::message> kept;
            for (size_t i = 0; i < c.flight.size(); ++i)
                if ((keep >> (i % 8)) & 1)
                    kept.push_back(std::move(c.flight[i]));
            c.flight.swap(kept);
            break;
        }
        case 3:
        {
            cluster_entry e;
            const uint8_t shape = in.byte();
            e.uid = in.byte() | (static_cast<uint64_t>(in.byte()) << 8);
            e.type = in.bytes(in.byte() % 24);
            e.index_uid = in.bytes(in.byte() % 16);
            if (shape & 1)
                e.primary_key = in.bytes(in.byte() % 8);
            e.received = in.byte();
            e.body = in.bytes(in.byte());
            if (shape & 2)
            {
                e = cluster_entry{};
                e.keys = in.bytes(in.byte());
            }
            const std::string d = socketley::search::cluster_entry_json(e);
            cluster_entry back;
            FUZZ_CHECK(socketley::search::read_cluster_entry(d, back), "an entry written reads");
            FUZZ_CHECK(back.keys.has_value() == e.keys.has_value(), "keys read as keys, a task as a task");
            if (e.keys)
                FUZZ_CHECK(*back.keys == *e.keys, "keys read back as written");
            if (raft::node* l = c.leader(); l && !e.keys)
            {
                c.proposed.emplace(d, e);
                (void)l->propose(d);
            }
            break;
        }
        case 4:
        {
            const size_t len = in.byte() | (static_cast<size_t>(in.byte()) << 8);
            const std::string body = in.bytes(len);
            wire::frame f;
            std::string why;
            if (wire::decode(body, f, &why) && f.kind == wire::kind::message && f.msg.to == 1)
            {
                c.forged = true;
                c.nodes[0]->step(f.msg);
            }
            break;
        }
        case 6:
        {
            raft::node* l = c.leader();
            const size_t k = c.slot_of(l);
            const auto next = l ? socketley::search::leader_next_uid(*l, c.applied[k], c.next_task[k]) : std::nullopt;
            if (!next)
                break;
            cluster_entry e;
            c.next_task[k] = *next;
            e.uid = c.next_task[k]++;
            e.type = "documentAdditionOrUpdate";
            e.index_uid = "i";
            // The term in the body keeps two tasks of one uid apart as data.
            e.body = std::to_string(l->term()) + ":" + std::to_string(e.uid) + ":" + in.bytes(in.byte() % 8);
            const std::string d = socketley::search::cluster_entry_json(e);
            c.enqueued.emplace(d, e.uid);
            if (l->propose(d).status != raft::propose_status::ok) {}
            break;
        }
        case 5:
        {
            const std::string d = in.bytes(in.byte());
            cluster_entry e;
            if (socketley::search::read_cluster_entry(d, e))
                FUZZ_CHECK(!e.keys || (e.type.empty() && e.index_uid.empty() && e.body.empty()),
                           "an entry holds a task or keys, never both");
            break;
        }
        }
        c.settle();
    }
    return 0;
}
