#include "fs_handles.h"

#include <algorithm>

namespace socketley::fs
{

namespace
{

constexpr uint32_t read_data = 0x00000001, write_data = 0x00000002, append_data = 0x00000004, execute = 0x00000020,
                   del = 0x00010000, maximum_allowed = 0x02000000, generic_all = 0x10000000,
                   generic_execute = 0x20000000, generic_write = 0x40000000, generic_read = 0x80000000;

}   // namespace

uint32_t uses_of_access(uint32_t a, bool writable)
{
    uint32_t u = 0;
    if (a & (read_data | execute | generic_read | generic_execute | generic_all | maximum_allowed))
        u |= use_read;
    if (a & (write_data | append_data | generic_write | generic_all) || (writable && (a & maximum_allowed)))
        u |= use_write;
    if (a & (del | generic_all) || (writable && (a & maximum_allowed)))
        u |= use_delete;
    return u;
}

fs_err handle_table::admit(std::string_view key, uint64_t id, uint32_t uses, uint32_t shares)
{
    uses &= use_all;
    shares &= use_all;
    auto& list = m_opens[std::string(key)];
    if (uses != 0)
        for (const open_entry& e : list)
            if (e.uses != 0 && ((uses & ~e.shares) != 0 || (e.uses & ~shares) != 0))
            {
                if (list.empty())
                    m_opens.erase(std::string(key));
                return fs_err::sharing;
            }
    list.push_back({id, uses, shares});
    m_keys[id] = std::string(key);
    return fs_err::ok;
}

void handle_table::release(uint64_t id)
{
    const auto k = m_keys.find(id);
    if (k == m_keys.end())
        return;
    const auto it = m_opens.find(k->second);
    if (it != m_opens.end())
    {
        std::erase_if(it->second, [id](const open_entry& e) { return e.id == id; });
        if (it->second.empty())
            m_opens.erase(it);
    }
    m_keys.erase(k);
}

void handle_table::rename(uint64_t id, std::string_view key)
{
    const auto k = m_keys.find(id);
    if (k == m_keys.end() || k->second == key)
        return;
    open_entry moved{};
    if (const auto it = m_opens.find(k->second); it != m_opens.end())
    {
        for (const open_entry& e : it->second)
            if (e.id == id)
                moved = e;
        std::erase_if(it->second, [id](const open_entry& e) { return e.id == id; });
        if (it->second.empty())
            m_opens.erase(it);
    }
    moved.id = id;
    m_opens[std::string(key)].push_back(moved);
    k->second = std::string(key);
}

void handle_table::drop_shard(uint32_t shard, uint32_t epoch)
{
    std::vector<uint64_t> gone;
    for (const auto& [id, key] : m_keys)
        if (static_cast<uint32_t>(id >> 48) == shard && static_cast<uint32_t>((id >> 32) & 0xFFFF) != epoch)
            gone.push_back(id);
    for (const uint64_t id : gone)
        release(id);
}

std::vector<open_entry> handle_table::opens_of(std::string_view key) const
{
    const auto it = m_opens.find(std::string(key));
    return it == m_opens.end() ? std::vector<open_entry>{} : it->second;
}

}   // namespace socketley::fs
