#include "db_versions.h"

#include <algorithm>

namespace socketley::sql::db
{

versions::versions(root start) : m_current(start) {}

uint64_t versions::publish(root r, std::vector<page_no> replaced, std::vector<page_no> young)
{
    m_current = r;
    ++m_version;
    if (!replaced.empty())
    {
        m_retained += replaced.size();
        m_held.push_back({m_version, std::move(replaced)});
    }
    if (!young.empty())
    {
        m_retained += young.size();
        m_young.push_back({m_version, std::move(young)});
    }
    return m_version;
}

uint64_t versions::pin()
{
    ++m_pinned[m_version];
    m_ts[m_version] = m_current.commit_ts;
    ++m_pin_count;
    return m_version;
}

bool versions::pin_at(uint64_t version, uint64_t ts)
{
    // A page replaced at V is gone once V was freed; a version reads every page replaced after it.
    if (version == 0 || version > m_version || version < m_freed_upto)
        return false;
    ++m_pinned[version];
    m_ts[version] = ts;
    ++m_pin_count;
    return true;
}

void versions::unpin(uint64_t version)
{
    const auto it = m_pinned.find(version);
    if (it == m_pinned.end())
        return;
    --m_pin_count;
    if (--it->second == 0)
    {
        m_pinned.erase(it);
        m_ts.erase(version);
    }
}

void versions::checkpointed(uint64_t version)
{
    if (version > m_durable)
        m_durable = version;
}

uint64_t versions::oldest_pinned_version() const
{
    return m_pinned.empty() ? 0 : m_pinned.begin()->first;
}

uint64_t versions::oldest_pinned_ts() const
{
    return m_ts.empty() ? 0 : m_ts.begin()->second;
}

void versions::collect(std::vector<page_no>& out, uint64_t remote)
{
    // A page replaced at version V is read by versions before V alone: free once none of them is pinned and the
    // durable checkpoint is at V or later.
    const uint64_t oldest = std::min(m_pinned.empty() ? UINT64_MAX : m_pinned.begin()->first, remote ? remote : UINT64_MAX);
    while (!m_young.empty() && m_young.front().version <= oldest)
    {
        const batch& b = m_young.front();
        out.insert(out.end(), b.pages.begin(), b.pages.end());
        m_retained -= b.pages.size();
        m_freed_upto = std::max(m_freed_upto, b.version);
        m_young.pop_front();
    }
    while (!m_held.empty())
    {
        const batch& b = m_held.front();
        if (b.version > oldest || b.version > m_durable)
            break;
        out.insert(out.end(), b.pages.begin(), b.pages.end());
        m_retained -= b.pages.size();
        m_freed_upto = std::max(m_freed_upto, b.version);
        m_held.pop_front();
    }
}

uint64_t versions::snapshot_pages() const
{
    if (m_pinned.empty())
        return 0;
    const uint64_t oldest = m_pinned.begin()->first;
    uint64_t n = 0;
    for (const batch& b : m_held)
    {
        if (b.version > m_durable)
            break;
        if (b.version > oldest)
            n += b.pages.size();
    }
    for (const batch& b : m_young)
        if (b.version > oldest)
            n += b.pages.size();
    return n;
}

size_t versions::oldest_pins() const
{
    size_t n = 0;
    const uint64_t ts = oldest_pinned_ts();
    for (auto it = m_ts.begin(); it != m_ts.end() && it->second == ts; ++it)
        n += m_pinned.at(it->first);
    return n;
}

void versions::held_upto(uint64_t version, std::vector<page_no>& out) const
{
    for (const auto* q : {&m_held, &m_young})
        for (const batch& b : *q)
        {
            if (b.version > version)
                break;
            out.insert(out.end(), b.pages.begin(), b.pages.end());
        }
}

}   // namespace socketley::sql::db
