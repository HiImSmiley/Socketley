#include "db_store.h"

namespace socketley::sql::db
{

snapshot::snapshot(snapshot&& o) noexcept : m_store(o.m_store), m_root(o.m_root), m_epoch(o.m_epoch)
{
    o.m_store = nullptr;
}

snapshot& snapshot::operator=(snapshot&& o) noexcept
{
    if (this != &o)
    {
        if (m_store)
            m_store->release(m_epoch);
        m_store = o.m_store;
        m_root = o.m_root;
        m_epoch = o.m_epoch;
        o.m_store = nullptr;
    }
    return *this;
}

snapshot::~snapshot()
{
    if (m_store)
        m_store->release(m_epoch);
}

}   // namespace socketley::sql::db
