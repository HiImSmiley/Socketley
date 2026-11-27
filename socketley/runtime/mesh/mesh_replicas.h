#pragma once
// The coordinations of one network as a Raft group (shared/cluster/raft_group): each dials every other over the
// upgrade a node makes, with the network's key at both ends of the Noise handshake, so a replica is whoever holds
// that key; Raft's messages go out on the link a replica dialled and come in on the links it accepted. What a record
// means and what the state is are the coordination's.
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "mesh_registry.h"
#include "../../shared/cluster/raft_group.h"
#include "../../shared/crypto/noise_primitives.h"
#include "../../shared/loop/event_loop_definitions.h"

class event_loop;
class runtime_instance;

namespace socketley::mesh
{

class replica_events
{
public:
    virtual ~replica_events() = default;
    // The whole state as a snapshot holds it, replacing what was applied.
    virtual void replica_restore(std::string_view state) = 0;
    // One committed record, in order, at every replica, the leader's own included.
    virtual void replica_entry(std::string_view record) = 0;
    // Entries through one of `term` are applied.
    virtual void replica_applied(uint64_t term) = 0;
    // The state as of what was applied, for a snapshot.
    virtual std::string replica_state() = 0;
    // This replica leads the group now, or stopped leading it.
    virtual void replica_leads(bool leader) = 0;
};

class replica_set
{
public:
    replica_set(event_loop& loop, io_handler* owner, runtime_instance& rt, replica_events& ev, const noise::keypair& key,
                std::string label);
    ~replica_set();

    // The group of `dir` recovered, or founded with `voters`; false with `why`.
    bool open(const std::string& dir, uint32_t self, const std::vector<uint32_t>& voters, std::string& why);
    // The replicas there are: the ones not dialled yet are, the ones gone are let go.
    void peers(const std::vector<replica_record>& all);
    // Raft's clock, every 100 ms.
    void tick();
    // Each second: links pinged, the silent ones closed, the ones down dialled again.
    void second(int64_t now);
    bool on_cqe(io_request* req, struct io_uring_cqe* cqe);
    void on_loop_turn();
    void stop();

    // A Raft message another replica sent on a link this one accepted.
    void step(uint32_t from, std::string_view body);
    bool leads() const;
    uint32_t leader() const;
    uint64_t term() const;
    uint32_t self() const { return m_self; }
    // A record for the log; false where this replica does not lead or the log takes no more now.
    bool propose(std::string record);
    // At the leader: one step of the membership toward `all`, a replica that is new added, one that is gone removed.
    void reconcile(const std::vector<replica_record>& all);
    // A line a replica: its number, where it is reached, voter or learner, link up or down, and whether it leads.
    std::string describe(const std::vector<replica_record>& all) const;

private:
    struct peer;

    void send(const raft::message& m);

    event_loop& m_loop;
    io_handler* m_owner;
    runtime_instance& m_rt;
    replica_events& m_ev;
    noise::keypair m_key;
    std::string m_label;
    uint32_t m_self{0};
    raft::raft_group m_group;
    std::vector<std::unique_ptr<peer>> m_peers;
    // Replicas that left, their connections stopped, kept while the ring may still owe them.
    std::vector<std::unique_ptr<peer>> m_left;
    bool m_led{false};
    bool m_stopped{false};
    int64_t m_last_change_ms{0};
};

}   // namespace socketley::mesh
