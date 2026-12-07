#include "db_sequence.h"

#include <algorithm>
#include <utility>

namespace socketley::sql::db
{

namespace
{

// Values reserved at once at least, as Postgres logs a sequence 32 values ahead (SEQ_LOG_VALS).
constexpr int64_t min_block = 32;
constexpr int64_t rowid_block = 1024;

sequence_desc rowid_sequence()
{
    sequence_desc d;
    d.start = 1;
    d.increment = 1;
    d.min = 1;
    d.max = INT64_MAX;
    d.cache = rowid_block;
    return d;
}

}   // namespace

std::string sequence_state(int64_t next)
{
    const type_ref t{types::int8, -1};
    datum d{};
    d.i64 = next;
    const bool nulls[1] = {false};
    std::string row;
    encode_row(std::span<const type_ref>(&t, 1), std::span<const datum>(&d, 1), std::span<const bool>(nulls, 1), row);
    return row;
}

bool read_sequence_state(std::string_view row, int64_t& next)
{
    const type_ref t{types::int8, -1};
    const uint16_t want[1] = {0};
    datum d{};
    bool null[1] = {false};
    arena a;
    if (!decode_row(std::span<const type_ref>(&t, 1), row, want, a, std::span<datum>(&d, 1), null) || null[0])
        return false;
    next = d.i64;
    return true;
}

block_allocator::answer block_allocator::next(tree_id state, const sequence_desc& d, std::string_view name, int64_t& out,
                                              db_error& err, std::function<void()> ready)
{
    slot& s = m_slots[state];
    if (s.failed)
    {
        err = std::exchange(s.failed, db_error{});
        return answer::error;
    }
    if (s.left > 0 && !s.reserving)
    {
        out = s.next;
        s.next += d.increment;
        --s.left;
        return answer::ok;
    }
    if (!s.reserving)
    {
        // A store without a ring reserves inside the call: the block is there now, and no one is to be woken.
        reserve(state, d, std::string(name));
        slot& now = m_slots[state];
        if (!now.reserving)
        {
            if (now.failed)
            {
                err = std::exchange(now.failed, db_error{});
                return answer::error;
            }
            if (now.left > 0)
            {
                out = now.next;
                now.next += d.increment;
                --now.left;
                return answer::ok;
            }
        }
    }
    m_slots[state].waiters.push_back(std::move(ready));
    return answer::wait;
}

block_allocator::answer block_allocator::next_row_id(tree_id state, int64_t& out, db_error& err, std::function<void()> ready)
{
    m_slots[state].row_ids = true;
    return next(state, rowid_sequence(), "row ids", out, err, std::move(ready));
}

void block_allocator::reserve(tree_id state, sequence_desc d, std::string name)
{
    const auto now = std::chrono::steady_clock::now();
    m_slots[state].reserving = true;
    // The next value no block took yet, as the newest committed state says.
    snapshot snap = m_store.latest();
    row_view rv;
    const step st = m_store.get(snap, state, "", rv, [this, state, d, name] {
        // The page came in: read again from the newest state.
        m_slots[state].reserving = false;
        reserve(state, d, name);
    });
    if (st == step::wait)
        return;
    if (st == step::error)
        return finish(state, db_error{"XX000", "the state of sequence \"" + name + "\" could not be read"}, 0, 0);
    int64_t first = d.start;
    if (st == step::row && !read_sequence_state(rv.bytes, first))
        return finish(state, db_error{"XX001", "the state of sequence \"" + name + "\" does not decode"}, 0, 0);
    if (const int64_t shift = std::exchange(m_slots[state].shift, 0); shift && st == step::row)
    {
        const __int128 moved = static_cast<__int128>(first) + shift;
        first = moved > INT64_MAX ? INT64_MAX : moved < INT64_MIN ? INT64_MIN : static_cast<int64_t>(moved);
    }
    const int64_t inc = d.increment ? d.increment : 1;
    if (inc > 0 && first > d.max)
    {
        if (!d.cycle)
            return finish(state, db_error{"2200H", "nextval: reached maximum value of sequence \"" + name + "\" (" +
                                                       std::to_string(d.max) + ")"}, 0, 0);
        first = d.min;
    }
    if (inc < 0 && first < d.min)
    {
        if (!d.cycle)
            return finish(state, db_error{"2200H", "nextval: reached minimum value of sequence \"" + name + "\" (" +
                                                       std::to_string(d.min) + ")"}, 0, 0);
        first = d.max;
    }
    // As many as the block holds, up to the bound.
    const __int128 room = inc > 0 ? (static_cast<__int128>(d.max) - first) / inc + 1
                                  : (static_cast<__int128>(first) - d.min) / -inc + 1;
    // Row ids, of which gaps cost nothing, come in growing blocks: a block's commit replaces pages that a long
    // statement's snapshot keeps (1M rows of a keyless COPY in blocks of 1024 passed the version store's bound).
    // A sequence's blocks grow while each lasts under a second, so a load waits on a few syncs, not one per 32 rows,
    // and a crash skips about a second of its values at most.
    int64_t block = std::max<int64_t>(d.cache, min_block);
    if (slot& s = m_slots[state]; s.row_ids || s.blocks == 0 || now - s.reserved_at < std::chrono::seconds(1))
    {
        block <<= std::min<uint8_t>(s.blocks, 10);
        s.blocks = static_cast<uint8_t>(std::min(s.blocks + 1, 10));
    }
    else
        s.blocks = 1;
    m_slots[state].reserved_at = now;
    const int64_t count = static_cast<int64_t>(std::min<__int128>(block, room));
    const __int128 after = static_cast<__int128>(first) + static_cast<__int128>(inc) * count;
    const int64_t next = after > INT64_MAX ? INT64_MAX : after < INT64_MIN ? INT64_MIN : static_cast<int64_t>(after);
    commit c;
    c.changes.push_back(change{state, std::string(), sequence_state(next)});
    std::vector<commit> cs;
    cs.push_back(std::move(c));
    m_store.commit(std::move(cs), [this, state, first, count](bool ok, std::vector<uint64_t>) {
        finish(state, ok ? db_error{} : refusal(), first, count);
    });
}

db_error block_allocator::refusal() const
{
    // A node of a cluster refuses for its group (not leading, leadership moving); a lone store only for the disk.
    std::string state, message;
    if (m_store.commit_refusal(state, message))
        return db_error{std::move(state), "could not write to the sequence's state: " + message};
    return db_error{"53100", "could not write to the sequence's state: the disk is full"};
}

void block_allocator::finish(tree_id state, db_error err, int64_t first, int64_t count)
{
    slot& s = m_slots[state];
    s.reserving = false;
    if (err)
        s.failed = std::move(err);
    else
    {
        s.next = first;
        s.left = count;
    }
    auto waiters = std::move(s.waiters);
    s.waiters.clear();
    for (auto& w : waiters)
        if (w)
            w();
}

block_allocator::answer block_allocator::set(tree_id state, const sequence_desc& d, std::string_view name, int64_t v,
                                             bool is_called, db_error& err, std::function<void()> ready)
{
    if (v < d.min || v > d.max)
    {
        err = db_error{"22003", "setval: value " + std::to_string(v) + " is out of bounds for sequence \"" +
                                    std::string(name) + "\" (" + std::to_string(d.min) + ".." + std::to_string(d.max) + ")"};
        return answer::error;
    }
    slot& s = m_slots[state];
    if (s.reserving)
    {
        s.waiters.push_back(std::move(ready));
        return answer::wait;
    }
    // Written at once; the values after it are given only once it is durable, so the next call waits for it.
    const int64_t next = is_called ? (d.increment > 0 && v > INT64_MAX - d.increment ? INT64_MAX : v + d.increment) : v;
    s.left = 0;
    s.reserving = true;
    commit c;
    c.changes.push_back(change{state, std::string(), sequence_state(next)});
    std::vector<commit> cs;
    cs.push_back(std::move(c));
    m_store.commit(std::move(cs), [this, state](bool ok, std::vector<uint64_t>) {
        finish(state, ok ? db_error{} : refusal(), 0, 0);
    });
    return answer::ok;
}

block_allocator::answer block_allocator::peek(tree_id state, const sequence_desc& d, int64_t& next, db_error& err,
                                              std::function<void()> ready)
{
    if (const auto it = m_slots.find(state); it != m_slots.end())
    {
        if (it->second.reserving)
        {
            it->second.waiters.push_back(std::move(ready));
            return answer::wait;
        }
        if (it->second.left > 0)
        {
            next = it->second.next;
            return answer::ok;
        }
    }
    row_view rv;
    const step st = m_store.get(m_store.latest(), state, "", rv, std::move(ready));
    if (st == step::wait)
        return answer::wait;
    next = d.start;
    if (st == step::error || (st == step::row && !read_sequence_state(rv.bytes, next)))
    {
        err = db_error{"XX000", "the state of a sequence could not be read"};
        return answer::error;
    }
    return answer::ok;
}

bool block_allocator::peek_in(txn& t, tree_id state, const sequence_desc& d, int64_t& next, db_error& err)
{
    next = d.start;
    if (const auto* own = t.own(state, ""); own && *own && !read_sequence_state(**own, next))
    {
        err = db_error{"XX001", "the state of a sequence does not decode"};
        return false;
    }
    return true;
}

sequence_desc block_allocator::row_ids() { return rowid_sequence(); }

bool block_allocator::next_in(txn& t, tree_id state, const sequence_desc& d, std::string_view name, int64_t& out,
                              db_error& err)
{
    int64_t first = d.start;
    if (const auto* own = t.own(state, ""); own && *own && !read_sequence_state(**own, first))
    {
        err = db_error{"XX001", "the state of sequence \"" + std::string(name) + "\" does not decode"};
        return false;
    }
    const int64_t inc = d.increment ? d.increment : 1;
    if ((inc > 0 && first > d.max) || (inc < 0 && first < d.min))
    {
        if (!d.cycle)
        {
            err = db_error{"2200H", std::string("nextval: reached ") + (inc > 0 ? "maximum" : "minimum") +
                                        " value of sequence \"" + std::string(name) + "\" (" +
                                        std::to_string(inc > 0 ? d.max : d.min) + ")"};
            return false;
        }
        first = inc > 0 ? d.min : d.max;
    }
    const __int128 after = static_cast<__int128>(first) + inc;
    const int64_t next = after > INT64_MAX ? INT64_MAX : after < INT64_MIN ? INT64_MIN : static_cast<int64_t>(after);
    if (db_error e = t.put(state, "", sequence_state(next)))
    {
        err = std::move(e);
        return false;
    }
    out = first;
    return true;
}

bool block_allocator::set_in(txn& t, tree_id state, const sequence_desc& d, std::string_view name, int64_t v,
                             bool is_called, db_error& err)
{
    if (v < d.min || v > d.max)
    {
        err = db_error{"22003", "setval: value " + std::to_string(v) + " is out of bounds for sequence \"" +
                                    std::string(name) + "\" (" + std::to_string(d.min) + ".." + std::to_string(d.max) + ")"};
        return false;
    }
    const int64_t next = is_called ? (d.increment > 0 && v > INT64_MAX - d.increment ? INT64_MAX : v + d.increment) : v;
    if (db_error e = t.put(state, "", sequence_state(next)))
    {
        err = std::move(e);
        return false;
    }
    return true;
}

void block_allocator::rebase(tree_id state, const sequence_desc& d, std::string name, int64_t old_increment)
{
    slot& s = m_slots[state];
    if (s.reserving)
    {
        s.waiters.push_back([this, state, d, name = std::move(name), old_increment] { rebase(state, d, name, old_increment); });
        return;
    }
    // A block in hand knows the last value given: setval of it at the new increment, so no value is skipped.
    if (s.left > 0)
    {
        const __int128 last = static_cast<__int128>(s.next) - old_increment;
        s.left = 0;
        db_error err;
        if (last >= d.min && last <= d.max && set(state, d, name, static_cast<int64_t>(last), true, err, {}) == answer::ok)
            return;
    }
    // Otherwise the stored state is the next value at the old increment.
    s.shift += d.increment - old_increment;
}

void block_allocator::forget(tree_id state)
{
    auto it = m_slots.find(state);
    if (it != m_slots.end() && !it->second.reserving)
        it->second.left = 0;
}

}   // namespace socketley::sql::db
