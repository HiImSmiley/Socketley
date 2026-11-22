#include "raft_group.h"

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
    if (!m_wal.open(loop, dir, rec, why))
    {
        m_node.reset();
        return false;
    }
    return true;
}

void raft_group::tick()
{
    if (!m_node || m_stopped)
        return;
    m_node->tick();
    pump();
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

void raft_group::pump()
{
    // One ready at a time, as the WAL takes one: what comes while one is written waits for its end.
    if (m_pumping || m_wal.busy())
    {
        m_again = true;
        return;
    }
    if (m_stopped || !m_node->has_ready())
        return;
    m_pumping = true;
    m_pending = m_node->take_ready();
    if (m_pending.soft && !(*m_pending.soft == m_soft))
    {
        m_soft = *m_pending.soft;
        if (m_hooks.on_soft)
            m_hooks.on_soft(m_soft);
    }
    const bool writing = m_wal.persist(m_pending, *m_node, [this](bool ok) { after_persist(ok); });
    m_pumping = false;
    if (writing)
        return;
    if (m_wal.failed())
    {
        m_stopped = true;
        if (m_hooks.on_fatal)
            m_hooks.on_fatal(m_wal.error());
        return;
    }
    after_persist(true);
}

void raft_group::after_persist(bool ok)
{
    if (!ok)
    {
        m_stopped = true;
        if (m_hooks.on_fatal)
            m_hooks.on_fatal(m_wal.error());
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
    if (m_hooks.snapshot_of && m_applied >= m_snap_index + compact_every)
        if (m_node->compact(m_applied, m_hooks.snapshot_of()))
            m_snap_index = m_applied;
    m_again = false;
    pump();
}

}   // namespace socketley::raft
