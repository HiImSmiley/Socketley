#include "raft_group.h"

#include <algorithm>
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
    bool initial = false;
    if (rec.segment.empty())
    {
        if (!fresh)
        {
            why = "no Raft state in " + dir;
            return false;
        }
        // Written without a sync, which the WAL makes on the ring before its first write: five syncs on the loop held
        // a node's every group seconds under a busy disk, and they elected anew.
        if (!storage::initialize(dir, *fresh, why, false) || !storage::recover(dir, rec, why))
            return false;
        initial = true;
    }
    data = rec.state.snap.data;
    m_applied = m_snap_index = rec.state.snap.index;
    options async = o;
    async.async_writes = true;
    m_node = std::make_unique<node>(async, std::move(rec.state));
    m_soft = soft_state{m_node->current_role(), m_node->leader(), m_node->term()};
    if (!m_wal->open(loop, dir, rec, why))
    {
        m_node.reset();
        return false;
    }
    // A released entry is read back from the WAL the group writes now.
    m_node->set_loader([this](index_t i, term_t t, std::string& out) { return m_wal->load(i, t, out); });
    if (initial && !m_wal->sync_initial(rec, [this](bool) { pump(); }))
    {
        why = dir + ": its first files could not be synced: " + std::strerror(errno);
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
    m_reads.clear();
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
    // A hook that steps, proposes or ticks from inside comes back here and is picked up by the loop below.
    if (m_pumping)
    {
        m_again = true;
        return;
    }
    if (m_stopped || !m_node)
        return;
    m_pumping = true;
    do
    {
        m_again = false;
        if (m_node->has_now())
            take_now();
        // One write at a time, as the WAL takes one: what comes meanwhile goes into the next.
        if (!m_stopped && !m_wal->busy() && (m_deferred || m_node->has_write()))
            start_write();
    } while (m_again && !m_stopped);
    m_pumping = false;
}

void raft_group::take_now()
{
    ready r = m_node->take_now();
    if (r.soft && !(*r.soft == m_soft))
    {
        m_soft = *r.soft;
        if (m_hooks.on_soft)
            m_hooks.on_soft(m_soft);
    }
    for (const message& m : r.messages)
        if (m_hooks.send)
            m_hooks.send(m);
    if (!r.committed.empty())
    {
        m_applied = r.committed.back().index;
        if (m_hooks.apply)
            m_hooks.apply(nullptr, r.committed);
    }
    m_reads.insert(m_reads.end(), r.reads.begin(), r.reads.end());
    release_reads();
    if (m_hooks.snapshot_of && m_applied >= m_snap_index + compact_every)
        if (m_node->compact(m_applied, m_hooks.snapshot_of()))
            m_snap_index = m_applied;
}

void raft_group::release_reads()
{
    if (m_reads.empty() || !m_hooks.reads)
        return;
    std::vector<read_state> ready_now;
    std::erase_if(m_reads, [&](const read_state& rs)
    {
        if (rs.index > m_applied)
            return false;
        ready_now.push_back(rs);
        return true;
    });
    if (!ready_now.empty())
        m_hooks.reads(ready_now);
}

void raft_group::start_write()
{
    // A write the ring had no room for is asked again as it was: nothing of it was written, nothing sent.
    if (!m_deferred)
        m_pending = m_node->take_write();
    const bool writing = m_wal->persist(m_pending, *m_node, [this](bool ok) { after_persist(ok); });
    m_deferred = !writing && m_wal->deferred();
    // The ring full this moment: the same write at the next tick, step or proposal, none taken before it.
    if (writing || m_deferred)
        return;
    if (m_wal->failed())
    {
        m_stopped = true;
        if (m_hooks.on_fatal)
            m_hooks.on_fatal(m_wal->error());
        return;
    }
    // Nothing in it for the disk: only messages that waited on an earlier write.
    finish_write();
    m_again = true;
}

void raft_group::stop()
{
    m_stopped = true;
    if (m_wal)
    {
        if (m_node)
            m_wal->note_commit(*m_node, true);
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
    // What the hooks call from inside waits for the core to hear of the write first.
    m_pumping = true;
    finish_write();
    m_pumping = false;
    pump();
}

void raft_group::finish_write()
{
    ready w = std::move(m_pending);
    m_pending = ready{};
    for (const message& m : w.messages)
        if (m_hooks.send)
            m_hooks.send(m);
    if (w.snap)
        m_snap_index = std::max(m_snap_index, w.snap->index);
    if (w.restore)
    {
        m_applied = w.restore->index;
        if (m_hooks.apply)
            m_hooks.apply(w.restore, {});
        release_reads();
    }
    m_node->write_done(w);
}

}   // namespace socketley::raft
