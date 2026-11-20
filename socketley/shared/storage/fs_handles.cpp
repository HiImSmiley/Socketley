#include "fs_handles.h"

#include <algorithm>

#include "../util/byte_codec.h"

namespace socketley::fs
{

namespace
{

constexpr uint32_t read_data = 0x00000001, write_data = 0x00000002, append_data = 0x00000004, execute = 0x00000020,
                   del = 0x00010000, maximum_allowed = 0x02000000, generic_all = 0x10000000,
                   generic_execute = 0x20000000, generic_write = 0x40000000, generic_read = 0x80000000;

// A key's locks a message may carry, far past what one file is locked in.
constexpr uint32_t max_ranges = 1u << 16;
constexpr size_t max_key = 4096;

// The last byte of a range as MS-FSA 2.1.4.10 counts it, offset + length - 1 (the byte before it for a range of no
// length), held at the end of the 64-bit space by a range an I/O would carry past it.
uint64_t last_of(uint64_t off, uint64_t len)
{
    if (len == 0)
        return off - 1;
    return off + (len - 1) < off ? ~uint64_t{0} : off + (len - 1);
}

// MS-FSA 2.1.4.10: the range {0, 0} meets no lock, and two ranges meet when each begins at or before the other's
// last byte.
bool overlap(uint64_t a, uint64_t alen, uint64_t b, uint64_t blen)
{
    if ((a == 0 && alen == 0) || (b == 0 && blen == 0))
        return false;
    return a <= last_of(b, blen) && last_of(a, alen) >= b;
}

// MS-FSA 2.1.4.10 with lock intent: another open's exclusive lock refuses every lock, an exclusive one refuses even
// its own open's exclusive request, and a shared one refuses any exclusive request.
bool refuses(const range_lock& held, uint64_t id, const range_req& want)
{
    if (!overlap(want.off, want.len, held.off, held.len))
        return false;
    return want.exclusive || (held.exclusive && held.id != id);
}

const std::vector<range_lock> no_ranges;

}   // namespace

bool range_blocked(const std::vector<range_lock>& held, uint64_t id, uint64_t off, uint64_t len, bool write)
{
    // MS-FSA 2.1.4.10 without lock intent: exclusive locks block all access of other opens, shared ones every write;
    // a read or a write of no bytes completes before locks are looked at (MS-FSA 2.1.5.2, 2.1.5.3).
    if (len == 0)
        return false;
    for (const range_lock& l : held)
    {
        if (!overlap(off, len, l.off, l.len))
            continue;
        if (write ? !(l.exclusive && l.id == id) : (l.exclusive && l.id != id))
            return true;
    }
    return false;
}

std::string encode_ranges(std::string_view key, const std::vector<range_lock>& held)
{
    bytes::writer w;
    w.bytes(key);
    w.u32(static_cast<uint32_t>(held.size()));
    for (const range_lock& l : held)
    {
        w.u64(l.id);
        w.u64(l.off);
        w.u64(l.len);
        w.flag(l.exclusive);
    }
    return w.take();
}

bool decode_ranges(std::string_view in, std::string& key, std::vector<range_lock>& held)
{
    bytes::reader r(in);
    uint32_t n = 0;
    if (!r.bytes(key, max_key) || !r.u32(n) || n > max_ranges || r.left() != 25ull * n)
        return false;
    held.clear();
    held.reserve(n);
    for (uint32_t i = 0; i < n; ++i)
    {
        range_lock l;
        if (!r.u64(l.id) || !r.u64(l.off) || !r.u64(l.len) || !r.flag(l.exclusive))
            return false;
        held.push_back(l);
    }
    return r.left() == 0;
}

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

bool handle_table::drop_ranges(uint64_t id, const std::string& key)
{
    const auto it = m_ranges.find(key);
    if (it == m_ranges.end())
        return false;
    const size_t n = std::erase_if(it->second, [id](const range_lock& l) { return l.id == id; });
    if (it->second.empty())
        m_ranges.erase(it);
    return n != 0;
}

std::vector<std::string> handle_table::release(uint64_t id)
{
    const auto k = m_keys.find(id);
    if (k == m_keys.end())
        return {};
    std::vector<std::string> changed;
    if (drop_ranges(id, k->second))
        changed.push_back(k->second);
    const auto it = m_opens.find(k->second);
    if (it != m_opens.end())
    {
        std::erase_if(it->second, [id](const open_entry& e) { return e.id == id; });
        if (it->second.empty())
            m_opens.erase(it);
    }
    m_keys.erase(k);
    return changed;
}

std::vector<std::string> handle_table::rename(uint64_t id, std::string_view key)
{
    const auto k = m_keys.find(id);
    if (k == m_keys.end() || k->second == key)
        return {};
    std::vector<std::string> changed;
    if (const auto r = m_ranges.find(k->second); r != m_ranges.end())
    {
        std::vector<range_lock> mine;
        for (const range_lock& l : r->second)
            if (l.id == id)
                mine.push_back(l);
        if (!mine.empty())
        {
            drop_ranges(id, k->second);
            auto& to = m_ranges[std::string(key)];
            to.insert(to.end(), mine.begin(), mine.end());
            changed = {k->second, std::string(key)};
        }
    }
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
    return changed;
}

std::vector<std::string> handle_table::drop_shard(uint32_t shard, uint32_t epoch)
{
    std::vector<uint64_t> gone;
    for (const auto& [id, key] : m_keys)
        if (static_cast<uint32_t>(id >> 48) == shard && static_cast<uint32_t>((id >> 32) & 0xFFFF) != epoch)
            gone.push_back(id);
    std::vector<std::string> changed;
    for (const uint64_t id : gone)
        for (std::string& k : release(id))
            if (std::find(changed.begin(), changed.end(), k) == changed.end())
                changed.push_back(std::move(k));
    return changed;
}

fs_err handle_table::lock(uint64_t id, const std::vector<range_req>& want, std::string& key)
{
    const auto k = m_keys.find(id);
    if (k == m_keys.end())
        return fs_err::stale;
    key = k->second;
    auto& held = m_ranges[key];
    const size_t before = held.size();
    // Each range against those held and those this request took before it, all of them let go at the first refused.
    for (const range_req& r : want)
    {
        for (const range_lock& l : held)
            if (refuses(l, id, r))
            {
                held.resize(before);
                if (held.empty())
                    m_ranges.erase(key);
                return fs_err::lock_conflict;
            }
        if (held.size() >= max_ranges)
        {
            held.resize(before);
            if (held.empty())
                m_ranges.erase(key);
            return fs_err::busy;
        }
        held.push_back({id, r.off, r.len, r.exclusive});
    }
    if (held.empty())
        m_ranges.erase(key);
    return fs_err::ok;
}

fs_err handle_table::unlock(uint64_t id, const std::vector<range_req>& ranges, std::string& key)
{
    const auto k = m_keys.find(id);
    if (k == m_keys.end())
        return fs_err::stale;
    key = k->second;
    const auto it = m_ranges.find(key);
    fs_err out = fs_err::ok;
    for (const range_req& r : ranges)
    {
        if (it == m_ranges.end())
            return fs_err::not_locked;
        auto& held = it->second;
        const auto l = std::find_if(held.begin(), held.end(),
                                    [&](const range_lock& h) { return h.id == id && h.off == r.off && h.len == r.len; });
        if (l == held.end())
        {
            out = fs_err::not_locked;
            break;
        }
        held.erase(l);
    }
    if (it != m_ranges.end() && it->second.empty())
        m_ranges.erase(it);
    return out;
}

const std::vector<range_lock>& handle_table::ranges_of(std::string_view key) const
{
    const auto it = m_ranges.find(std::string(key));
    return it == m_ranges.end() ? no_ranges : it->second;
}

std::vector<std::string> handle_table::locked_keys() const
{
    std::vector<std::string> out;
    out.reserve(m_ranges.size());
    for (const auto& [k, v] : m_ranges)
        out.push_back(k);
    return out;
}

std::vector<open_entry> handle_table::opens_of(std::string_view key) const
{
    const auto it = m_opens.find(std::string(key));
    return it == m_opens.end() ? std::vector<open_entry>{} : it->second;
}

}   // namespace socketley::fs
