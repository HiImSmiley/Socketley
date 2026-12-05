#include "raft_group.h"

#include <cerrno>
#include <cstring>
#include <ctime>

#include <stdio.h>

namespace socketley::raft
{

bool raft_group::open(event_loop& loop, const std::string& dir, const options& o, const persisted* fresh, hooks h,
                      std::string& data, std::string& why)
{
    m_hooks = std::move(h);
    storage::recovery rec;
    if (!storage::recover(dir, rec, why))
        return false;
    if (rec.segment.empty())
    {
        if (!fresh)
        {
            why = "no Raft state in " + dir;
            return false;
        }
        if (!storage::initialize(dir, *fresh, why) || !storage::recover(dir, rec, why))
            return false;
    }
    data = rec.state.snap.data;
    m_applied = m_snap_index = rec.state.snap.index;
    m_node = std::make_unique<node>(o, std::move(rec.state));
    m_soft = soft_state{m_node->current_role(), m_node->leader(), m_node->term()};
    if (!m_wal->open(loop, dir, rec, why))
    {
        m_node.reset();
        return false;
    }
    return true;
}

membership raft_group::last_config(const persisted& state)
{
    membership m{state.snap.voters, state.snap.learners};
    for (const entry& e : state.log)
        if (e.type == entry_type::config)
            m = decode_config(e.data);
    return m;
}

bool raft_group::refound(event_loop& loop, const std::string& dir, const options& o, std::vector<node_id> voters,
                         std::vector<node_id> learners, std::string data, std::string& why)
{
    if (!m_node || m_wal->busy() || m_pumping)
    {
        why = "the controller's log is being written; ask again";
        return false;
    }
    persisted fresh;
    fresh.hard.term = m_node->term() + 1;
    fresh.snap.index = m_applied;
    fresh.snap.term = m_node->term_at(m_applied).value_or(m_node->current_snapshot().term);
    fresh.snap.voters = std::move(voters);
    fresh.snap.learners = std::move(learners);
    fresh.snap.data = std::move(data);
    const std::string aside = dir + ".before-promote-" + std::to_string(std::time(nullptr));
    if (::rename(dir.c_str(), aside.c_str()) != 0)
    {
        why = dir + " could not be moved aside: " + std::strerror(errno);
        return false;
    }
    m_wal->retire();
    m_old_wals.push_back(std::move(m_wal));
    m_wal = std::make_unique<storage::wal>();
    m_node.reset();
    m_pending = ready{};
    m_pumping = m_again = m_stopped = m_deferred = false;
    std::string ignored;
    hooks h = m_hooks;
    if (!open(loop, dir, o, &fresh, std::move(h), ignored, why))
    {
        why += " (the old state is in " + aside + ")";
        m_stopped = true;
        return false;
    }
    pump();
    return true;
}

void raft_group::tick()
{
    if (!m_node || m_stopped)
        return;
    m_node->tick();
    pump();
    m_wal->note_commit(*m_node);
}

void raft_group::step(const message& m)
{
    if (!m_node || m_stopped)
        return;
    m_node->step(m);
    pump();
}

proposal raft_group::propose(std::string data)
{
    if (!m_node || m_stopped)
        return {propose_status::not_leader, 0, 0, no_node};
    proposal p = m_node->propose(std::move(data));
    pump();
    return p;
}

proposal raft_group::propose_add(node_id id)
{
    if (!m_node || m_stopped)
        return {propose_status::not_leader, 0, 0, no_node};
    proposal p = m_node->propose_add(id);
    pump();
    return p;
}

proposal raft_group::propose_add_learner(node_id id)
{
    if (!m_node || m_stopped)
        return {propose_status::not_leader, 0, 0, no_node};
    proposal p = m_node->propose_add_learner(id);
    pump();
    return p;
}

proposal raft_group::propose_remove(node_id id)
{
    if (!m_node || m_stopped)
        return {propose_status::not_leader, 0, 0, no_node};
    proposal p = m_node->propose_remove(id);
    pump();
    return p;
}

bool raft_group::transfer_leadership(node_id to)
{
    if (!m_node || m_stopped)
        return false;
    const bool ok = m_node->transfer_leadership(to);
    pump();
    return ok;
}

bool raft_group::read_index(uint64_t request)
{
    if (!m_node || m_stopped)
        return false;
    const bool ok = m_node->read_index(request);
    pump();
    return ok;
}

bool raft_group::compact(index_t index, std::string data)
{
    if (!m_node || m_stopped || !m_node->compact(index, std::move(data)))
        return false;
    m_snap_index = index;
    pump();
    return true;
}

void raft_group::pump()
{
    // One ready at a time, as the WAL takes one: what comes while one is written waits for its end.
    if (m_pumping || m_wal->busy())
    {
        m_again = true;
        return;
    }
    if (m_stopped || (!m_deferred && !m_node->has_ready()))
        return;
    m_pumping = true;
    // A ready the ring had no room for is asked again as it was: nothing of it was written, nothing sent.
    if (!m_deferred)
    {
        m_pending = m_node->take_ready();
        if (m_pending.soft && !(*m_pending.soft == m_soft))
        {
            m_soft = *m_pending.soft;
            if (m_hooks.on_soft)
                m_hooks.on_soft(m_soft);
        }
    }
    const bool writing = m_wal->persist(m_pending, *m_node, [this](bool ok) { after_persist(ok); });
    m_pumping = false;
    m_deferred = !writing && m_wal->deferred();
    // The ring full this moment: the same ready at the next tick, step or proposal, none taken before it.
    if (writing || m_deferred)
        return;
    if (m_wal->failed())
    {
        m_stopped = true;
        if (m_hooks.on_fatal)
            m_hooks.on_fatal(m_wal->error());
        return;
    }
    after_persist(true);
}

void raft_group::stop()
{
    m_stopped = true;
    if (m_wal)
    {
        if (m_node)
            m_wal->note_commit(*m_node);
        m_wal->retire();
    }
}

void raft_group::after_persist(bool ok)
{
    // A chain that ends after the stop is no failure of this group's: its directory may be another's by now.
    if (m_stopped)
        return;
    if (!ok)
    {
        m_stopped = true;
        if (m_hooks.on_fatal)
            m_hooks.on_fatal(m_wal->error());
        return;
    }
    if (m_stopped)
        return;
    ready r = std::move(m_pending);
    m_pending = ready{};
    for (const message& m : r.messages)
        if (m_hooks.send)
            m_hooks.send(m);
    if (r.snap)
        m_snap_index = r.snap->index;
    if (r.restore)
        m_applied = r.restore->index;
    if (!r.committed.empty())
        m_applied = r.committed.back().index;
    if ((r.restore || !r.committed.empty()) && m_hooks.apply)
        m_hooks.apply(r.restore, r.committed);
    if (!r.reads.empty() && m_hooks.reads)
        m_hooks.reads(r.reads);
    if (m_hooks.snapshot_of && m_applied >= m_snap_index + compact_every)
        if (m_node->compact(m_applied, m_hooks.snapshot_of()))
            m_snap_index = m_applied;
    m_again = false;
    pump();
}

}   // namespace socketley::raft
