#include "db_locks.h"

#include <algorithm>
#include <chrono>

namespace socketley::sql::db
{

namespace
{

uint64_t now_us()
{
    using namespace std::chrono;
    return static_cast<uint64_t>(duration_cast<microseconds>(steady_clock::now().time_since_epoch()).count());
}

// For each mode, the modes it conflicts with, as one bit per mode (Postgres' tables 13.2, 13.3; advisory: share and
// exclusive).
constexpr uint8_t table_conflicts[8] = {0x80, 0xc0, 0xf0, 0xf8, 0xec, 0xfc, 0xfe, 0xff};
constexpr uint8_t row_conflicts[4] = {0x8, 0xc, 0xe, 0xf};
constexpr uint8_t advisory_conflicts[2] = {0x2, 0x3};

uint8_t conflict_mask(lock_kind kind, uint8_t mode)
{
    switch (kind)
    {
    case lock_kind::table: return mode < 8 ? table_conflicts[mode] : 0xff;
    case lock_kind::row: return mode < 4 ? row_conflicts[mode] : 0xff;
    case lock_kind::advisory: return mode < 2 ? advisory_conflicts[mode] : 0xff;
    }
    return 0xff;
}

// Whether holding `held` keeps out everything `want` keeps out, so asking for `want` adds nothing.
bool covers(lock_kind kind, uint8_t held, uint8_t want)
{
    const uint8_t w = conflict_mask(kind, want);
    return held == want || (conflict_mask(kind, held) & w) == w;
}

constexpr uint8_t weak_table_modes = 0x07;   // access share, row share, row exclusive

// A table mode that conflicts with a weak one: share and stronger.
bool strong_table_mode(uint8_t mode) { return (conflict_mask(lock_kind::table, mode) & weak_table_modes) != 0; }

}   // namespace

int64_t lock_manager::wall_us()
{
    using namespace std::chrono;
    return duration_cast<microseconds>(system_clock::now().time_since_epoch()).count() - int64_t{946684800} * 1000000;
}

bool lock_conflicts(lock_kind kind, uint8_t a, uint8_t b) { return (conflict_mask(kind, a) >> b) & 1; }

std::string lock_manager::name_of(lock_kind kind, uint32_t tree, std::string_view key)
{
    std::string n;
    n.reserve(5 + key.size());
    n += static_cast<char>(kind);
    for (int s = 24; s >= 0; s -= 8)
        n += static_cast<char>((tree >> s) & 0xff);
    n.append(key);
    return n;
}

bool lock_manager::grantable(const target& t, uint64_t owner, uint8_t mode, size_t ahead) const
{
    bool holds_some = false;
    for (const holder& h : t.holders)
    {
        if (h.owner == owner)
            holds_some = true;
        else if (lock_conflicts(t.kind, mode, h.mode))
            return false;
    }
    // A table or advisory request queues behind an earlier conflicting one, unless its session already holds the lock;
    // a row lock compatible with its holders is taken past waiters, as Postgres' tuple locks let it.
    if (!holds_some && t.kind != lock_kind::row)
        for (size_t i = 0; i < ahead && i < t.waiters.size(); ++i)
            if (t.waiters[i].owner != owner && lock_conflicts(t.kind, mode, t.waiters[i].mode))
                return false;
    return true;
}

void lock_manager::blockers(const target& t, size_t index, uint64_t owner, uint8_t mode, std::vector<uint64_t>& out) const
{
    bool holds_some = false;
    for (const holder& h : t.holders)
    {
        if (h.owner == owner)
            holds_some = true;
        else if (lock_conflicts(t.kind, mode, h.mode))
            out.push_back(h.owner);
    }
    if (!holds_some && t.kind != lock_kind::row)
        for (size_t i = 0; i < index && i < t.waiters.size(); ++i)
            if (t.waiters[i].owner != owner && lock_conflicts(t.kind, mode, t.waiters[i].mode))
                out.push_back(t.waiters[i].owner);
}

bool lock_manager::reaches(uint64_t from, uint64_t to, std::vector<uint64_t>& seen) const
{
    if (from == to)
        return true;
    if (std::find(seen.begin(), seen.end(), from) != seen.end())
        return false;
    seen.push_back(from);
    const auto w = m_waiting.find(from);
    if (w == m_waiting.end())
        return false;
    const target& t = m_targets.at(w->second);
    size_t index = 0;
    while (index < t.waiters.size() && t.waiters[index].owner != from)
        ++index;
    if (index == t.waiters.size())
        return false;
    std::vector<uint64_t> next;
    blockers(t, index, from, t.waiters[index].mode, next);
    for (const uint64_t n : next)
        if (reaches(n, to, seen))
            return true;
    return false;
}

void lock_manager::grant(target& t, uint64_t owner, uint8_t mode, bool session, uint32_t level)
{
    for (holder& h : t.holders)
        if (h.owner == owner && h.mode == mode && h.session == session)
        {
            if (t.kind == lock_kind::advisory)
                ++h.count;
            h.level = std::min(h.level, level);
            return;
        }
    // The owner's list names each target once: only a target it held in no mode before is new to it (the target's
    // few holders say so, where searching the list made a load of n rows take n squared steps).
    const bool held_before = std::any_of(t.holders.begin(), t.holders.end(), [&](const holder& h) { return h.owner == owner; });
    t.holders.push_back({owner, mode, session, level, 1});
    if (!held_before)
        m_owned[owner].push_back(name_of(t.kind, t.tree, t.key));
}

bool lock_manager::acquire_fast(uint64_t owner, uint32_t tree, uint8_t mode, uint32_t level)
{
    if (((weak_table_modes >> mode) & 1) == 0 || m_strong.contains(tree))
        return false;
    auto it = m_fast.find(owner);
    if (it == m_fast.end())
    {
        if (m_fast_spare.empty())
            it = m_fast.try_emplace(owner).first;
        else
        {
            fast_map::node_type n = std::move(m_fast_spare.back());
            m_fast_spare.pop_back();
            n.key() = owner;
            it = m_fast.insert(std::move(n)).position;
        }
    }
    std::vector<fast_lock>& mine = it->second;
    for (fast_lock& f : mine)
        if (f.tree == tree && covers(lock_kind::table, f.mode, mode))
        {
            f.level = std::min(f.level, level);
            return true;
        }
    mine.push_back({tree, mode, level});
    return true;
}

void lock_manager::fast_done(fast_map::iterator f)
{
    if (!f->second.empty())
        return;
    constexpr size_t spares = 256;
    if (m_fast_spare.size() < spares)
        m_fast_spare.push_back(m_fast.extract(f));
    else
        m_fast.erase(f);
}

void lock_manager::to_target(uint32_t tree)
{
    target* t = nullptr;
    for (auto& [owner, mine] : m_fast)
        for (size_t i = 0; i < mine.size();)
        {
            if (mine[i].tree != tree)
            {
                ++i;
                continue;
            }
            if (!t)
            {
                auto [it, fresh] = m_targets.try_emplace(name_of(lock_kind::table, tree, {}));
                t = &it->second;
                if (fresh)
                {
                    t->kind = lock_kind::table;
                    t->tree = tree;
                }
            }
            grant(*t, owner, mine[i].mode, false, mine[i].level);
            mine[i] = mine.back();
            mine.pop_back();
        }
}

void lock_manager::recount(uint32_t tree)
{
    uint32_t n = 0;
    if (const auto it = m_targets.find(name_of(lock_kind::table, tree, {})); it != m_targets.end())
    {
        for (const holder& h : it->second.holders)
            n += strong_table_mode(h.mode);
        for (const waiter& w : it->second.waiters)
            n += strong_table_mode(w.mode);
    }
    if (n)
        m_strong[tree] = n;
    else
        m_strong.erase(tree);
}

void lock_manager::recount_named(const std::string& name)
{
    if (name.size() == 5 && name[0] == static_cast<char>(lock_kind::table))
        recount((uint32_t{static_cast<uint8_t>(name[1])} << 24) | (uint32_t{static_cast<uint8_t>(name[2])} << 16) |
                (uint32_t{static_cast<uint8_t>(name[3])} << 8) | uint32_t{static_cast<uint8_t>(name[4])});
}

lock_status lock_manager::acquire(const lock_request& r, done_fn done)
{
    if (r.kind != lock_kind::table)
        return acquire_target(r, std::move(done));
    if (strong_table_mode(r.mode))
        to_target(r.tree);
    const lock_status st = acquire_target(r, std::move(done));
    recount(r.tree);
    return st;
}

lock_status lock_manager::acquire_target(const lock_request& r, done_fn done)
{
    const std::string name = name_of(r.kind, r.tree, r.key);
    auto [it, fresh] = m_targets.try_emplace(name);
    target& t = it->second;
    if (fresh)
    {
        t.kind = r.kind;
        t.tree = r.tree;
        t.key.assign(r.key);
        uint64_t owner = 0;
        uint8_t mode = 0;
        uint32_t level = 0;
        if (r.kind == lock_kind::row && m_spilled && m_spilled(r.tree, r.key, owner, mode, level))
            grant(t, owner, mode, false, level);
    }
    // A row or table lock already held as strongly needs nothing more.
    if (r.kind != lock_kind::advisory)
        for (holder& h : t.holders)
            if (h.owner == r.owner && covers(r.kind, h.mode, r.mode))
            {
                h.level = std::min(h.level, r.level);
                return lock_status::granted;
            }
    if (grantable(t, r.owner, r.mode, t.waiters.size()))
    {
        grant(t, r.owner, r.mode, r.session, r.level);
        return lock_status::granted;
    }
    if (r.wait != lock_wait::block)
    {
        drop_if_empty(name);
        return lock_status::busy;
    }
    std::vector<uint64_t> by;
    blockers(t, t.waiters.size(), r.owner, r.mode, by);
    for (const uint64_t b : by)
    {
        std::vector<uint64_t> seen;
        if (reaches(b, r.owner, seen))
        {
            drop_if_empty(name);
            ++m_deadlocks;
            return lock_status::deadlock;
        }
    }
    t.waiters.push_back({r.owner, r.mode, r.session, r.level, r.deadline_ms, std::move(done), now_us()});
    m_waiting[r.owner] = name;
    ++m_waits;
    return lock_status::waiting;
}

void lock_manager::take_rows(uint64_t owner, uint32_t tree, uint32_t level,
                             std::vector<std::pair<std::string, uint8_t>>& out)
{
    const auto o = m_owned.find(owner);
    if (o == m_owned.end())
        return;
    // Another tree's or kind's lock is told by its name, before any lookup.
    const std::string mine = name_of(lock_kind::row, tree, {});
    std::erase_if(o->second, [&](const std::string& n) {
        if (!n.starts_with(mine))
            return false;
        const auto it = m_targets.find(n);
        if (it == m_targets.end())
            return false;
        const target& t = it->second;
        if (t.kind != lock_kind::row || t.tree != tree || !t.waiters.empty() || t.holders.size() != 1 ||
            t.holders[0].owner != owner || t.holders[0].level != level || t.holders[0].session)
            return false;
        out.emplace_back(t.key, t.holders[0].mode);
        m_targets.erase(it);
        return true;
    });
    if (o->second.empty())
        m_owned.erase(o);
}

bool lock_manager::holds(uint64_t owner, lock_kind kind, uint32_t tree, std::string_view key, uint8_t mode) const
{
    if (kind == lock_kind::table)
        if (const auto f = m_fast.find(owner); f != m_fast.end())
            for (const fast_lock& x : f->second)
                if (x.tree == tree && covers(kind, x.mode, mode))
                    return true;
    const auto it = m_targets.find(name_of(kind, tree, key));
    if (it == m_targets.end())
        return false;
    for (const holder& h : it->second.holders)
        if (h.owner == owner && covers(kind, h.mode, mode))
            return true;
    return false;
}

void lock_manager::advance(const std::string& name, std::vector<std::pair<done_fn, lock_status>>& wake)
{
    const auto it = m_targets.find(name);
    if (it == m_targets.end())
        return;
    target& t = it->second;
    for (size_t i = 0; i < t.waiters.size();)
    {
        waiter& w = t.waiters[i];
        if (!grantable(t, w.owner, w.mode, i))
        {
            ++i;
            continue;
        }
        grant(t, w.owner, w.mode, w.session, w.level);
        const uint64_t waited = now_us() - w.since_us;
        m_wait_us += waited;
        if (waited > 1000000)
        {
            long_waits& l = m_long[static_cast<size_t>(t.kind)];
            ++l.waits;
            l.wait_us += waited;
        }
        m_waiting.erase(w.owner);
        wake.emplace_back(std::move(w.done), lock_status::granted);
        t.waiters.erase(t.waiters.begin() + static_cast<std::ptrdiff_t>(i));
    }
}

void lock_manager::drop_if_empty(const std::string& name)
{
    const auto it = m_targets.find(name);
    if (it != m_targets.end() && it->second.holders.empty() && it->second.waiters.empty())
        m_targets.erase(it);
}

template <class Keep>
void lock_manager::release_where(uint64_t owner, Keep keep)
{
    if (const auto f = m_fast.find(owner); f != m_fast.end())
    {
        std::erase_if(f->second, [&](const fast_lock& x) { return !keep(holder{owner, x.mode, false, x.level, 1}); });
        fast_done(f);
    }
    const auto o = m_owned.find(owner);
    if (o == m_owned.end())
        return;
    std::vector<std::string> names = std::move(o->second);
    m_owned.erase(o);
    std::vector<std::string> still;
    std::vector<std::pair<done_fn, lock_status>> wake;
    for (const std::string& n : names)
    {
        const auto it = m_targets.find(n);
        if (it == m_targets.end())
            continue;
        auto& hs = it->second.holders;
        hs.erase(std::remove_if(hs.begin(), hs.end(), [&](const holder& h) { return h.owner == owner && !keep(h); }),
                 hs.end());
        if (std::any_of(hs.begin(), hs.end(), [&](const holder& h) { return h.owner == owner; }))
            still.push_back(n);
    }
    if (!still.empty())
        m_owned[owner] = std::move(still);
    for (const std::string& n : names)
    {
        advance(n, wake);
        drop_if_empty(n);
        recount_named(n);
    }
    for (auto& [fn, st] : wake)
        if (fn)
            fn(st);
}

void lock_manager::release_transaction(uint64_t owner)
{
    release_where(owner, [](const holder& h) { return h.session; });
}

void lock_manager::hand_over(uint64_t from, uint64_t to)
{
    // Its fast table locks are all the transaction's, and `to` is new: the list changes hands whole.
    if (auto f = m_fast.find(from); f != m_fast.end() && !m_fast.contains(to))
    {
        auto node = m_fast.extract(f);
        node.key() = to;
        m_fast.insert(std::move(node));
    }
    const auto o = m_owned.find(from);
    if (o == m_owned.end())
        return;
    std::vector<std::string> names = std::move(o->second);
    m_owned.erase(o);
    std::vector<std::string> kept, moved;
    for (std::string& n : names)
    {
        const auto it = m_targets.find(n);
        if (it == m_targets.end())
            continue;
        bool stays = false, goes = false;
        for (holder& h : it->second.holders)
            if (h.owner == from && h.session)
                stays = true;
            else if (h.owner == from)
            {
                h.owner = to;
                goes = true;
            }
        if (stays && goes)
            kept.push_back(n);
        if (goes)
            moved.push_back(std::move(n));
        else if (stays)
            kept.push_back(std::move(n));
    }
    if (!kept.empty())
        m_owned[from] = std::move(kept);
    if (!moved.empty())
    {
        auto& to_list = m_owned[to];
        to_list.insert(to_list.end(), std::make_move_iterator(moved.begin()), std::make_move_iterator(moved.end()));
    }
}

void lock_manager::release_from_level(uint64_t owner, uint32_t level)
{
    release_where(owner, [level](const holder& h) { return h.session || h.level < level; });
}

void lock_manager::relevel(uint64_t owner, uint32_t level, uint32_t to)
{
    if (const auto f = m_fast.find(owner); f != m_fast.end())
        for (fast_lock& x : f->second)
            if (x.level >= level)
                x.level = to;
    const auto o = m_owned.find(owner);
    if (o == m_owned.end())
        return;
    for (const std::string& n : o->second)
    {
        const auto it = m_targets.find(n);
        if (it == m_targets.end())
            continue;
        for (holder& h : it->second.holders)
            if (h.owner == owner && !h.session && h.level >= level)
                h.level = to;
    }
}

uint64_t lock_manager::advisory_holder(uint32_t form, std::string_view key) const
{
    const auto it = m_targets.find(name_of(lock_kind::advisory, form, key));
    return it == m_targets.end() || it->second.holders.empty() ? 0 : it->second.holders.front().owner;
}

bool lock_manager::unlock_advisory(uint64_t owner, uint32_t form, std::string_view key, advisory_mode mode)
{
    const std::string name = name_of(lock_kind::advisory, form, key);
    const auto it = m_targets.find(name);
    if (it == m_targets.end())
        return false;
    auto& hs = it->second.holders;
    const auto h = std::find_if(hs.begin(), hs.end(), [&](const holder& x) {
        return x.owner == owner && x.session && x.mode == static_cast<uint8_t>(mode);
    });
    if (h == hs.end())
        return false;
    if (--h->count > 0)
        return true;
    hs.erase(h);
    if (std::none_of(hs.begin(), hs.end(), [&](const holder& x) { return x.owner == owner; }))
    {
        auto& owned = m_owned[owner];
        owned.erase(std::remove(owned.begin(), owned.end(), name), owned.end());
        if (owned.empty())
            m_owned.erase(owner);
    }
    std::vector<std::pair<done_fn, lock_status>> wake;
    advance(name, wake);
    drop_if_empty(name);
    for (auto& [fn, st] : wake)
        if (fn)
            fn(st);
    return true;
}

void lock_manager::release_session_locks(uint64_t owner)
{
    release_where(owner, [](const holder& h) { return !h.session; });
}

void lock_manager::release_session(uint64_t owner)
{
    cancel(owner);
    release_where(owner, [](const holder&) { return false; });
}

void lock_manager::cancel(uint64_t owner, lock_status status)
{
    const auto w = m_waiting.find(owner);
    if (w == m_waiting.end())
        return;
    const std::string name = w->second;
    m_waiting.erase(w);
    target& t = m_targets.at(name);
    done_fn fn;
    for (auto i = t.waiters.begin(); i != t.waiters.end(); ++i)
        if (i->owner == owner)
        {
            fn = std::move(i->done);
            t.waiters.erase(i);
            break;
        }
    std::vector<std::pair<done_fn, lock_status>> wake;
    wake.emplace_back(std::move(fn), status);
    // Those queued behind it may go now.
    advance(name, wake);
    drop_if_empty(name);
    recount_named(name);
    for (auto& [f, st] : wake)
        if (f)
            f(st);
}

void lock_manager::expire(uint64_t now_ms)
{
    std::vector<uint64_t> late;
    for (const auto& [owner, name] : m_waiting)
        for (const waiter& w : m_targets.at(name).waiters)
            if (w.owner == owner && w.deadline != 0 && w.deadline <= now_ms)
                late.push_back(owner);
    for (const uint64_t o : late)
        cancel(o, lock_status::timeout);
}

uint64_t lock_manager::next_deadline() const
{
    uint64_t next = 0;
    for (const auto& [owner, name] : m_waiting)
        for (const waiter& w : m_targets.at(name).waiters)
            if (w.owner == owner && w.deadline != 0 && (next == 0 || w.deadline < next))
                next = w.deadline;
    return next;
}

std::vector<lock_manager::held_lock> lock_manager::list() const
{
    std::vector<held_lock> out;
    for (const auto& [owner, mine] : m_fast)
        for (const fast_lock& x : mine)
            out.push_back({lock_kind::table, x.tree, {}, x.mode, owner, true, false});
    for (const auto& [name, t] : m_targets)
    {
        for (const holder& h : t.holders)
            out.push_back({t.kind, t.tree, t.key, h.mode, h.owner, true, h.session});
        for (const waiter& w : t.waiters)
            out.push_back({t.kind, t.tree, t.key, w.mode, w.owner, false, w.session});
    }
    return out;
}

}   // namespace socketley::sql::db
