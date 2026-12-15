#include "cache_store.h"
#include "../../shared/ipc/cache_shard_map.h"
#include "../../shared/ipc/ipc_framing.h"
#include "../../shared/util/logging.h"
#include "../../shared/util/long_double_text.h"
#include "../../shared/util/rdb_object.h"
#include "../../shared/util/rdb_writer.h"
#include <fstream>
#include <cstring>
#include <random>
#include <charconv>
#include <cmath>
#include <limits>
#include <cerrno>
#include <cctype>
#include <cstdlib>
#include <cstdio>
#include <algorithm>
#include <type_traits>
#include <iterator>
#include <condition_variable>
#include <deque>
#include <memory>
#include <mutex>
#include <system_error>
#include <thread>
#include "../../shared/util/glob_match.h"
#include "../../shared/util/wall_clock.h"
#include <fcntl.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/stat.h>

// ─── Per-entry cost (see the constants in cache_store.h) ───

size_t cache_store::entry_cost(std::string_view key, const std::string& val)
{
    return stored_string(key) + stored_string(val);
}

size_t cache_store::entry_cost(std::string_view key, const list_inner& deq)
{
    size_t bytes = stored_string(key) + shape_cost(deq);
    for (const auto& e : deq) bytes += stored_string(e);
    return bytes;
}

size_t cache_store::entry_cost(std::string_view key, const set_inner& members)
{
    size_t bytes = stored_string(key) + shape_cost(members);
    for (const auto& e : members) bytes += stored_string(e);
    return bytes;
}

// ─── Sorted sets ────────────────────────────────────────────────────────────

size_t cache_store::entry_cost(std::string_view key, const zset_inner& members)
{
    size_t bytes = stored_string(key) + shape_cost(members);
    // Twice per member, because the ordered view holds a copy of the name.
    for (const auto& [sc, m] : members.order) bytes += 2 * stored_string(m);
    return bytes;
}

int cache_store::zadd(std::string_view key, double score, std::string_view member)
{
    check_expiry(key);

    // A key found here is a sorted set, so the four cross-map probes are owed
    // only when it is not -- the shortcut lpush, rpush, sadd and hset already
    // take, and the one this function was the last to be without.
    auto it = m_zsets.find(key);
    if (it != m_zsets.end())
    {
        double old = 0.0;
        if (it->second.score_of(member, old))
        {
            // A score that moves is a move in the ordered view too, and the
            // old pair has to go before the new one arrives or the member is
            // in there twice.
            if (old != score)
                rescore(it->second, member, old, score);
            touch_lru(key);
            return 0;
        }
    }

    if (it == m_zsets.end() && has_type_conflict_for_zset(key))
        return -1;

    const zset_inner* had = it == m_zsets.end() ? nullptr : &it->second;
    if (!check_memory(2 * stored_string(member.size()) + new_key_cost(key.size())
                      + zset_member_overhead + member_growth(had, score, member.size()), key))
        return -1;

    if (it == m_zsets.end())
    {
        it = m_zsets.emplace(std::string(key), zset_inner{}).first;
        it->second.add(score, member);
        ++m_zset_members;
        // The key's own bytes with it, which a new sorted set was never charged.
        track_add(entry_cost(it->first, it->second));
        touch_lru(key);
        return 1;
    }

    const size_t shape = shape_cost(it->second);
    it->second.add(score, member);
    ++m_zset_members;
    // The delta and not two full walks: entry_cost() sums every member, so
    // every zadd was O(n) in the set's size and filling one was O(n squared).
    // The number is the same one those two walks produced -- a member costs
    // its name twice, because the ordered view holds a copy.
    track_add(2 * stored_string(member.size()));
    reshape(shape, shape_cost(it->second));
    touch_lru(key);
    return 1;
}

void cache_store::zset_widen(std::string_view key)
{
    auto it = m_zsets.find(key);
    if (it == m_zsets.end() || it->second.order.big())
        return;
    const size_t shape = shape_cost(it->second);
    it->second.order.widen();
    reshape(shape, shape_cost(it->second));
}

void cache_store::rescore(zset_inner& z, std::string_view member, double old, double score)
{
    // Not refused for room: the member is already paid for, and what can grow
    // is the packed buffer by a wider score or the index by a rebuild.
    const size_t shape = shape_cost(z);
    z.rescore(member, old, score);
    reshape(shape, shape_cost(z));
}

bool cache_store::zrem(std::string_view key, std::string_view member)
{
    check_expiry(key);
    auto it = m_zsets.find(key);
    if (it == m_zsets.end())
        return false;
    double old = 0.0;
    if (!it->second.score_of(member, old))
        return false;

    const size_t shape = shape_cost(it->second);
    it->second.remove(member, old);
    --m_zset_members;
    // The same delta zadd charges, for the same reason.
    track_sub(2 * stored_string(member.size()));
    reshape(shape, shape_cost(it->second));

    // An empty sorted set is not a key, the way an empty list is not one here.
    if (it->second.empty())
    {
        track_sub(entry_cost(it->first, it->second));
        m_zsets.erase(it);
        m_expiry.erase(std::string(key));
        drop_lru(key);
    }
    return true;
}

bool cache_store::zscore(std::string_view key, std::string_view member, double& out) const
{
    auto it = m_zsets.find(key);
    if (it == m_zsets.end())
        return false;
    return it->second.score_of(member, out);
}

size_t cache_store::zcard(std::string_view key) const
{
    auto it = m_zsets.find(key);
    return it == m_zsets.end() ? 0 : it->second.size();
}

bool cache_store::zrank(std::string_view key, std::string_view member, size_t& out,
                        bool reverse) const
{
    auto it = m_zsets.find(key);
    if (it == m_zsets.end())
        return false;
    double sc = 0.0;
    if (!it->second.score_of(member, sc))
        return false;

    // The spans crossed on the way down are the rank, so this is O(log n) and
    // not a walk.  It was a walk, and at fifty thousand members that was
    // thirty-three times slower than Redis.
    const size_t rank = it->second.order.rank(sc, member);
    if (rank == zskiplist::npos)
        return false;
    out = reverse ? it->second.size() - 1 - rank : rank;
    return true;
}

void cache_store::zrange(std::string_view key, int64_t start, int64_t stop,
                         std::vector<std::pair<std::string_view, double>>& out,
                         bool reverse) const
{
    auto it = m_zsets.find(key);
    if (it == m_zsets.end())
        return;

    const int64_t n = static_cast<int64_t>(it->second.size());
    if (start < 0) start += n;
    if (stop  < 0) stop  += n;
    if (start < 0) start = 0;
    if (stop >= n) stop = n - 1;
    if (start > stop || start >= n)
        return;

    out.reserve(out.size() + static_cast<size_t>(stop - start + 1));
    const auto& ord = it->second.order;
    // Sought rather than counted to.  ZRANGE z 9000 9010 used to walk nine
    // thousand nodes before emitting anything; at() lands on the first one.
    if (!reverse)
    {
        auto e = ord.at(static_cast<size_t>(start));
        for (int64_t i = start; i <= stop && e != ord.end(); ++i, ++e)
            out.emplace_back(std::string_view(e->second), e->first);
    }
    else
    {
        // Index i from the back is index n-1-i from the front.
        auto e = ord.at(static_cast<size_t>(n - 1 - start));
        for (int64_t i = start; i <= stop; ++i)
        {
            if (e == ord.end()) break;
            out.emplace_back(std::string_view(e->second), e->first);
            if (e == ord.begin()) break;
            --e;
        }
    }
}

cache_store::zincr_result
cache_store::zincrby(std::string_view key, double delta, std::string_view member,
                     double& out)
{
    // One lookup and one walk for a member that is there, where going through
    // zscore, zadd and a zscore to check was three lookups and five walks of
    // a small set -- ZINCRBY read 1.15x Redis beside ZADD's 1.75x.
    check_expiry(key);
    auto it = m_zsets.find(key);
    double current = 0.0;
    const bool had = it != m_zsets.end() && it->second.score_of(member, current);
    out = had ? current + delta : delta;

    // inf plus -inf is NaN, and a NaN score is in every range and in none: it
    // compares false against both bounds, so `zrangebyscore k 0 1` answered with
    // a member whose score was NaN.  Refused BEFORE anything is written, which
    // is what leaves the set as it was -- incrbyfloat one screen up refuses the
    // same way and for the same reason.
    //
    // It also broke the check below, which is how this surfaced: NaN == NaN is
    // false, so the store reported a failure for a write it had just made and
    // the door turned that into a type conflict.
    //
    // An INFINITE score is fine and stays allowed: a zset may hold one, and
    // Redis refuses only the NaN here.
    if (std::isnan(out))
        return zincr_result::not_a_number;

    if (had)
    {
        if (out != current)
            rescore(it->second, member, current, out);
        touch_lru(key);
        return zincr_result::ok;
    }

    // A new member: zadd carries the type check and the memory refusal, and
    // either is the one answer this door has for a write that did not happen.
    return zadd(key, out, member) == 1 ? zincr_result::ok : zincr_result::type_conflict;
}

size_t cache_store::entry_cost(std::string_view key, const hash_inner& fields)
{
    size_t bytes = stored_string(key) + shape_cost(fields);
    for (const auto& [f, v] : fields) bytes += stored_string(f) + stored_string(v);
    return bytes;
}

// ─── Type conflict checks (fast-path: empty() avoids hash lookups) ───

bool cache_store::has_type_conflict_for_string(std::string_view key) const
{
    // Lists, sets and hashes are usually empty or unconflicting, and the
    // empty() checks are O(1) fast paths.
    if (__builtin_expect(!m_lists.empty() && m_lists.count(key), 0)) return true;
    if (__builtin_expect(!m_sets.empty() && m_sets.count(key), 0)) return true;
    if (__builtin_expect(!m_hashes.empty() && m_hashes.count(key), 0)) return true;
    if (__builtin_expect(!m_zsets.empty() && m_zsets.count(key), 0)) return true;
    if (__builtin_expect(!m_streams.empty() && m_streams.count(key), 0)) return true;
    if (__builtin_expect(!m_ext.empty() && m_ext.count(key), 0)) return true;
    return false;
}

bool cache_store::has_type_conflict_for_list(std::string_view key) const
{
    if (!m_data.empty() && m_data.count(key)) return true;
    if (!m_sets.empty() && m_sets.count(key)) return true;
    if (!m_hashes.empty() && m_hashes.count(key)) return true;
    if (!m_zsets.empty() && m_zsets.count(key)) return true;
    if (!m_streams.empty() && m_streams.count(key)) return true;
    if (!m_ext.empty() && m_ext.count(key)) return true;
    return false;
}

bool cache_store::has_type_conflict_for_set(std::string_view key) const
{
    if (!m_data.empty() && m_data.count(key)) return true;
    if (!m_lists.empty() && m_lists.count(key)) return true;
    if (!m_hashes.empty() && m_hashes.count(key)) return true;
    if (!m_zsets.empty() && m_zsets.count(key)) return true;
    if (!m_streams.empty() && m_streams.count(key)) return true;
    if (!m_ext.empty() && m_ext.count(key)) return true;
    return false;
}

bool cache_store::has_type_conflict_for_hash(std::string_view key) const
{
    if (!m_data.empty() && m_data.count(key)) return true;
    if (!m_lists.empty() && m_lists.count(key)) return true;
    if (!m_sets.empty() && m_sets.count(key)) return true;
    if (!m_zsets.empty() && m_zsets.count(key)) return true;
    if (!m_streams.empty() && m_streams.count(key)) return true;
    if (!m_ext.empty() && m_ext.count(key)) return true;
    return false;
}

// The fifth type asks the same question the other four do, which is why this
// is a fifth copy and not a loop: each one names the maps that are NOT its own.
bool cache_store::has_type_conflict_for_zset(std::string_view key) const
{
    if (!m_data.empty()   && m_data.count(key))   return true;
    if (!m_lists.empty()  && m_lists.count(key))  return true;
    if (!m_sets.empty()   && m_sets.count(key))   return true;
    if (!m_hashes.empty() && m_hashes.count(key)) return true;
    if (!m_streams.empty() && m_streams.count(key)) return true;
    if (!m_ext.empty() && m_ext.count(key)) return true;
    return false;
}

bool cache_store::has_type_conflict_for_stream(std::string_view key) const
{
    return holds_other_type(key, 'x');
}

// ─── Streams ────────────────────────────────────────────────────────────────

const stream_inner* cache_store::stream_get(std::string_view key) const
{
    auto it = m_streams.find(key);
    if (it == m_streams.end())
        return nullptr;
    const_cast<cache_store*>(this)->touch_lru(key);
    return &it->second;
}

stream_inner* cache_store::stream_find(std::string_view key)
{
    auto it = m_streams.find(key);
    return it == m_streams.end() ? nullptr : &it->second;
}

stream_inner* cache_store::stream_make(std::string_view key, size_t growth)
{
    if (has_type_conflict_for_stream(key))
        return nullptr;
    if (!check_memory(new_key_cost(key.size()) + stream_entry_extra + growth, key))
        return nullptr;
    auto it = m_streams.emplace(std::string(key), stream_inner{}).first;
    track_add(entry_cost(it->first, it->second));
    touch_lru(key);
    return &it->second;
}

// ─── Strings ───

void cache_store::drop_expiry(std::string_view key)
{
    // Guarded on empty() to keep a cache with no TTLs free of the lookup, and
    // taken through the iterator because erase() does not accept a
    // string_view.
    if (m_expiry.empty())
        return;
    auto eit = m_expiry.find(key);
    if (eit != m_expiry.end())
        m_expiry.erase(eit);
}

bool cache_store::set(std::string_view key, std::string_view value)
{
    encoding_forget(key);
    // Fast path for a key that already exists as a string, which avoids the
    // type-conflict cross-map lookups.
    auto it = m_data.find(key);
    if (__builtin_expect(it != m_data.end(), 1))
    {
        // Growing an existing value has to clear the same bar as creating one,
        // which this path skipped, so a 10-byte value could be replaced by a
        // 100 MB one without maxmemory being consulted.
        if (__builtin_expect(m_max_memory != 0 && value.size() > it->second.size(), 0))
        {
            // The delta is between what the two values cost and not their
            // lengths, because assign() reallocates to twice the old capacity
            // rather than to fit.
            const size_t held = stored_string(it->second);
            const size_t want = rewritten_string(it->second, value.size());
            if (want > held && !check_memory(want - held, key))
                return false;
            // check_memory() will not take the key it was named, so `it` is
            // still live, and re-acquired anyway because that guarantee
            // belongs to another function.
            it = m_data.find(key);
        }

        if (__builtin_expect(it != m_data.end(), 1))
        {
            // Past the last refusal, so the write is going ahead and the key's
            // old deadline goes.
            drop_expiry(key);
            track_sub(stored_string(it->second));
            // Use assign() instead of operator= to potentially reuse existing allocation
            it->second.assign(value.data(), value.size());
            track_add(stored_string(it->second));
            touch_lru(key);
            return true;
        }
        // Unreachable while check_memory() honours the key it is named — but if
        // it ever stops doing so, insert the key as a new one rather than write
        // through a node that is gone.
    }

    // Slow path: new key — check type conflicts
    if (__builtin_expect(has_type_conflict_for_string(key), 0))
        return false;

    if (__builtin_expect(!check_memory(stored_string(value.size()) + new_key_cost(key.size()), key), 0))
        return false;

    drop_expiry(key);
    auto [it2, inserted] = m_data.try_emplace(std::string(key), std::string(value));
    if (!inserted)
        it2->second = std::string(value);
    track_add(entry_cost(it2->first, it2->second));
    touch_lru(key);
    return true;
}

bool cache_store::get(std::string_view key, std::string& out) const
{
    auto it = m_data.find(key);
    if (it == m_data.end())
        return false;

    out = it->second;
    return true;
}

const std::string* cache_store::get_ptr(std::string_view key) const
{
    auto it = m_data.find(key);
    if (__builtin_expect(it == m_data.end(), 0))
        return nullptr;
    // Prefetch the value string data — it's likely about to be read by encode_bulk_into
    __builtin_prefetch(it->second.data(), 0, 1);
    const_cast<cache_store*>(this)->touch_lru(key);
    return &it->second;
}

const std::string* cache_store::check_expiry_and_get_ptr(std::string_view key)
{
    // Combined expiry check and get in minimal probes, which for the common
    // case is one empty() test and one find() rather than two find() probes.

    if (__builtin_expect(!m_expiry.empty(), 0))
    {
        auto eit = m_expiry.find(key);
        if (eit != m_expiry.end())
        {
            if (clock_now() >= eit->second)
            {
                // Expired — remove
                m_expiry.erase(eit);
                if (m_on_kexp) m_on_kexp(m_on_kexp_ctx, key);
                note_lazy(key, m_lazy.expire);
                drop_lru(key);
                drop_value(key);
                return nullptr;
            }
        }
    }

    auto it = m_data.find(key);
    if (__builtin_expect(it == m_data.end(), 0))
        return nullptr;
    // Prefetch the value string data for encode_bulk_into
    __builtin_prefetch(it->second.data(), 0, 1);
    touch_lru(key);
    return &it->second;
}

const std::string* cache_store::get_ptr_hashed(std::string_view key, uint64_t h)
{
    if (__builtin_expect(!m_expiry.empty(), 0))
        return check_expiry_and_get_ptr(key);
    std::string* v = m_data.find_value(key, h);
    if (__builtin_expect(v == nullptr, 0))
        return nullptr;
    __builtin_prefetch(v->data(), 0, 1);
    touch_lru(key);
    return v;
}

bool cache_store::set_hashed(std::string_view key, uint64_t h, std::string_view value)
{
    encoding_forget(key);
    // Only an existing string that does not grow under a memory limit; anything else is set()'s.
    std::string* v = m_data.find_value(key, h);
    if (__builtin_expect(v == nullptr || (m_max_memory != 0 && value.size() > v->size()), 0))
        return set(key, value);
    drop_expiry(key);
    track_sub(stored_string(*v));
    v->assign(value.data(), value.size());
    track_add(stored_string(*v));
    touch_lru(key);
    return true;
}

// ─── Lists ───

bool cache_store::lpush(std::string_view key, std::string_view val)
{
    return push(key, val, true) != 0;
}

bool cache_store::rpush(std::string_view key, std::string_view val)
{
    return push(key, val, false) != 0;
}

size_t cache_store::push(std::string_view key, std::string_view val, bool front)
{
    // A key past its deadline but not yet swept would take the element and lose it with the sweep.
    check_expiry(key);
    auto it = m_lists.find(key);
    if (it != m_lists.end())
    {
        // The key is named to check_memory() so eviction cannot take it,
        // because `it` has to survive the call and the emplace below went
        // through a freed node.
        if (!check_memory(stored_string(val.size()) + list_elem_overhead
                          + push_growth(&it->second, val.size(), front), key))
            return 0;
        const size_t shape = shape_cost(it->second);
        if (front) it->second.push_front(val); else it->second.push_back(val);
        ++m_list_elems;
        track_add(stored_string(val.size()));
        reshape(shape, shape_cost(it->second));
        touch_lru(key);
        return it->second.size();
    }

    if (has_type_conflict_for_list(key))
        return 0;

    if (!check_memory(stored_string(val.size()) + new_key_cost(key.size()) + list_elem_overhead
                      + push_growth(nullptr, val.size(), front), key))
        return 0;

    auto nit = m_lists.emplace(std::string(key), list_inner{}).first;
    if (front) nit->second.push_front(val); else nit->second.push_back(val);
    ++m_list_elems;
    track_add(entry_cost(nit->first, nit->second));
    touch_lru(key);
    return 1;
}

bool cache_store::lpop(std::string_view key, std::string& out)
{
    auto it = m_lists.find(key);
    if (it == m_lists.end() || it->second.empty())
        return false;

    // Charged by length, as the push was: an element may be bytes in a packed
    // buffer and have no capacity of its own.
    const size_t shape = shape_cost(it->second);
    it->second.pop_front(out);
    after_pop(it, key, stored_string(out.size()), shape);
    return true;
}

bool cache_store::rpop(std::string_view key, std::string& out)
{
    auto it = m_lists.find(key);
    if (it == m_lists.end() || it->second.empty())
        return false;

    const size_t shape = shape_cost(it->second);
    it->second.pop_back(out);
    after_pop(it, key, stored_string(out.size()), shape);
    return true;
}

void cache_store::after_pop(list_map::iterator it, std::string_view key, size_t elem_cost,
                            size_t shape_before)
{
    --m_list_elems;
    track_sub(elem_cost);
    reshape(shape_before, shape_cost(it->second));

    // An empty list is not a key.
    if (it->second.empty())
    {
        track_sub(entry_cost(it->first, it->second));
        encoding_forget(it->first); m_lists.erase(it);
        m_expiry.erase(std::string(key));
        drop_lru(key);
    }
}

int cache_store::llen(std::string_view key) const
{
    auto it = m_lists.find(key);
    if (it == m_lists.end())
        return 0;
    return static_cast<int>(it->second.size());
}

const list_inner* cache_store::list_ptr(std::string_view key) const
{
    auto it = m_lists.find(key);
    if (it == m_lists.end())
        return nullptr;
    return &it->second;
}

std::optional<std::string_view> cache_store::lindex(std::string_view key, int idx) const
{
    auto it = m_lists.find(key);
    if (it == m_lists.end())
        return std::nullopt;

    const auto& deq = it->second;
    int len = static_cast<int>(deq.size());

    if (idx < 0)
        idx += len;
    if (idx < 0 || idx >= len)
        return std::nullopt;

    return deq.at(static_cast<size_t>(idx));
}

// ─── Sets ───

int cache_store::sadd(std::string_view key, std::string_view member)
{
    check_expiry(key);
    auto it = m_sets.find(key);
    if (it != m_sets.end())
    {
        // A member already held costs nothing, so it is answered before the admission check.
        if (it->second.count(member) != 0)
            return 0;
        // Named for the same reason as in lpush(): `it` must survive the call.
        if (!check_memory(stored_string(member.size()) + set_elem_overhead
                          + set_growth(&it->second), key))
            return -1;
        const size_t shape = shape_cost(it->second);
        auto [mit, inserted] = it->second.emplace(member);
        if (inserted)
        {
            ++m_set_elems;
            track_add(stored_string(*mit));
            reshape(shape, shape_cost(it->second));
            touch_lru(key);
        }
        return inserted ? 1 : 0;
    }

    if (has_type_conflict_for_set(key))
        return -1;

    if (!check_memory(stored_string(member.size()) + new_key_cost(key.size()) + set_elem_overhead
                      + set_growth(nullptr), key))
        return -1;

    auto nit = m_sets.emplace(std::string(key), set_inner{}).first;
    nit->second.emplace(member);
    ++m_set_elems;
    track_add(entry_cost(nit->first, nit->second));
    touch_lru(key);
    return 1;
}

bool cache_store::srem(std::string_view key, std::string_view member)
{
    auto it = m_sets.find(key);
    if (it == m_sets.end())
        return false;

    auto mit = it->second.find(member);
    if (mit == it->second.end())
        return false;

    const size_t shape = shape_cost(it->second);
    track_sub(stored_string(*mit));
    it->second.erase(mit);
    it->second.shrink_if_sparse();
    --m_set_elems;
    reshape(shape, shape_cost(it->second));
    forget_member_ttl(key, member);

    if (it->second.empty())
    {
        track_sub(entry_cost(it->first, it->second));
        encoding_forget(it->first); m_sets.erase(it);
        m_expiry.erase(std::string(key));
        drop_lru(key);
        if (__builtin_expect(!m_mttl.empty(), 0)) drop_member_ttls(key);
    }
    return true;
}

bool cache_store::sismember(std::string_view key, std::string_view member) const
{
    auto it = m_sets.find(key);
    if (it == m_sets.end())
        return false;
    return it->second.count(member) > 0;
}

int cache_store::scard(std::string_view key) const
{
    auto it = m_sets.find(key);
    if (it == m_sets.end())
        return 0;
    return static_cast<int>(it->second.size());
}

const set_inner* cache_store::set_ptr(std::string_view key) const
{
    auto it = m_sets.find(key);
    if (it == m_sets.end())
        return nullptr;
    return &it->second;
}

// ─── Set algebra ───

// Shared shape: every key must be a set or absent, and a key that is neither
// stops the whole command.  Checked BEFORE any work, so a WRONGTYPE never
// arrives after a partial answer.
int cache_store::sinter(const std::string_view* keys, size_t n,
                        std::vector<std::string>& out) const
{
    if (n == 0) return 0;
    // Every key's type first, as Redis does: an absent set ahead of a string still answers WRONGTYPE.
    for (size_t i = 0; i < n; ++i)
        if (holds_other_type(keys[i], 't')) return -1;
    std::vector<const set_inner*> sets;
    sets.reserve(n);
    for (size_t i = 0; i < n; ++i)
    {
        const set_inner* sp = set_ptr(keys[i]);
        if (!sp || sp->empty()) return 0;      // one empty set empties the lot
        sets.push_back(sp);
    }
    // Walk the smallest, probe the rest: the cost is then the smallest set
    // times the number of sets, not the first one named.
    size_t smallest = 0;
    for (size_t i = 1; i < sets.size(); ++i)
        if (sets[i]->size() < sets[smallest]->size()) smallest = i;
    for (const auto& m : *sets[smallest])
    {
        bool in_all = true;
        for (size_t i = 0; i < sets.size() && in_all; ++i)
            if (i != smallest && sets[i]->find(m) == sets[i]->end()) in_all = false;
        if (in_all) out.emplace_back(m);
    }
    return 0;
}

int cache_store::sunion(const std::string_view* keys, size_t n,
                        std::vector<std::string>& out) const
{
    set_inner seen;
    for (size_t i = 0; i < n; ++i)
    {
        if (holds_other_type(keys[i], 't')) return -1;
        const set_inner* sp = set_ptr(keys[i]);
        if (!sp) continue;
        for (const auto& m : *sp)
            if (seen.insert(m).second) out.emplace_back(m);
    }
    return 0;
}

int cache_store::sdiff(const std::string_view* keys, size_t n,
                       std::vector<std::string>& out) const
{
    if (n == 0) return 0;
    for (size_t i = 0; i < n; ++i)
        if (holds_other_type(keys[i], 't')) return -1;
    const set_inner* first = set_ptr(keys[0]);
    if (!first) return 0;
    // The other sets looked up once, absent and repeated ones dropped: looked up again for every member, a thousand
    // absent names of a kilobyte cost every member a megabyte of hashing.
    std::vector<const set_inner*> others;
    std::unordered_set<const set_inner*> named;
    for (size_t i = 1; i < n; ++i)
    {
        const set_inner* sp = set_ptr(keys[i]);
        if (sp == first)
            return 0;
        if (sp && named.insert(sp).second)
            others.push_back(sp);
    }
    for (const auto& m : *first)
    {
        bool elsewhere = false;
        for (size_t i = 0; i < others.size() && !elsewhere; ++i)
            if (others[i]->find(m) != others[i]->end()) elsewhere = true;
        if (!elsewhere) out.emplace_back(m);
    }
    return 0;
}

size_t cache_store::sreplace(std::string_view dest, std::vector<std::string>&& members)
{
    if (members.empty())
    {
        del(dest);
        return 0;                       // an empty result leaves no key behind
    }
    set_inner s;
    s.reserve(members.size());
    for (auto& m : members) s.insert(std::move(m));
    const size_t n = s.size();
    // Admitted before the destination goes, as COPY is: the result is a new
    // copy of its members, so a union of two large sets doubles them, and
    // Redis refuses the STORE forms with -OOM.
    if (m_max_memory != 0)
    {
        const size_t need  = new_key_cost(dest.size()) + entry_cost(dest, s) + n * set_elem_overhead;
        const bool   taken = exists(dest);
        const size_t freed = taken ? key_cost(dest) : 0;   // what replacing dest gives back
        if (need > freed && !check_memory(need - freed, dest))
            return sreplace_refused;
        // Eviction may have taken the destination, whose room was then counted twice.
        if (taken && !exists(dest) && !check_memory(need, dest))
            return sreplace_refused;
    }
    // Gone first, so a destination that was a string or a list stops being one
    // -- Redis replaces the key outright and does not answer WRONGTYPE here.
    del(dest);
    auto it = m_sets.emplace(std::string(dest), std::move(s)).first;
    m_set_elems += n;
    track_add(entry_cost(it->first, it->second));
    touch_lru(dest);
    return n;
}

size_t cache_store::sreplace_from(char op, std::string_view dest, const std::string_view* keys, size_t n,
                                  std::vector<std::string>&& members)
{
    if (__builtin_expect(m_mttl_live == 0, 1))
        return sreplace(dest, std::move(members));
    // Read before the destination, which may be one of the sources, is replaced.
    const std::vector<int64_t> at = merged_member_ttls(op, keys, n, members);
    std::vector<std::string> named;
    if (!at.empty()) named = members;
    const size_t card = sreplace(dest, std::move(members));
    if (card == sreplace_refused || card == 0)
        return card;
    for (size_t j = 0; j < at.size(); ++j)
        if (at[j] >= 0) set_member_ttl(dest, named[j], at[j]);
    return card;
}

int cache_store::smove(std::string_view src, std::string_view dst,
                       std::string_view member)
{
    if (holds_other_type(src, 't') || holds_other_type(dst, 't')) return -1;
    auto it = m_sets.find(src);
    if (it == m_sets.end()) return 0;
    if (it->second.find(member) == it->second.end()) return 0;
    if (src == dst) return 1;     // Redis's no-op, where the removal below took it out
    // Taken from the source only once the destination has it, so a failure
    // between the two cannot lose the member.
    const pin_source keep(*this, src);
    // The member moves with its deadline, and one without replaces the deadline the destination's had.
    const int64_t at = member_ttl(src, member);
    if (sadd(dst, member) < 0) return 0;
    srem(src, member);
    if (at >= 0) set_member_ttl(dst, member, at);
    else forget_member_ttl(dst, member);
    return 1;
}

// ─── Whole-key operations ───

// Written once as a template because doing it five times by hand is five
// chances to forget one container -- which has already happened twice in this
// file, to dump_commands and to holds_other_type.
template <typename Map>
bool cache_store::move_one(Map& m, size_t* elems, std::string_view src, std::string_view dst,
                           bool keep)
{
    auto it = m.find(src);
    if (it == m.end())
        return false;
    if (keep)
    {
        auto copy = it->second;                 // before the insert can rehash
        auto nit = m.insert_or_assign(std::string(dst), std::move(copy)).first;
        if (elems) *elems += nit->second.size();
        track_add(entry_cost(nit->first, nit->second));
    }
    else
    {
        // The value moves whole, its blocks and capacities with it, so only
        // the name's cost changes and a rename stays O(1).
        track_sub(stored_string(it->first));
        auto held = std::move(it->second);
        m.erase(it);
        m.insert_or_assign(std::string(dst), std::move(held));
        track_add(stored_string(dst));
    }
    touch_lru(dst);
    return true;
}

size_t cache_store::value_cost(std::string_view key) const
{
    const auto value = [&](const auto& it, size_t elem_overhead) {
        return entry_cost(it->first, it->second) - stored_string(it->first)
             + it->second.size() * elem_overhead;
    };
    if (auto it = m_data.find(key);   it != m_data.end())   return value(it, 0);
    if (auto it = m_lists.find(key);  it != m_lists.end())  return value(it, list_elem_overhead);
    if (auto it = m_sets.find(key);   it != m_sets.end())   return value(it, set_elem_overhead) + member_ttl_cost(key);
    if (auto it = m_hashes.find(key); it != m_hashes.end()) return value(it, hash_field_overhead) + member_ttl_cost(key);
    if (auto it = m_zsets.find(key);  it != m_zsets.end())  return value(it, zset_member_overhead);
    if (auto it = m_streams.find(key); it != m_streams.end()) return value(it, 0);
    if (auto it = m_ext.find(key); it != m_ext.end()) return entry_cost(it->first, it->second) - stored_string(it->first);
    return 0;
}

size_t cache_store::key_cost(std::string_view key) const
{
    return stored_string(key) + key_entry_overhead + value_cost(key)
         + (m_lru.contains(key) ? lru_entry_overhead + lru_key_copies(key.size()) : 0)
         + (m_expiry.count(key) ? expiry_entry_overhead : 0);
}

int cache_store::rename_key(std::string_view src, std::string_view dst, bool nx)
{
    check_expiry(src);
    check_expiry(dst);
    if (!exists(src))
        return -2;
    if (src == dst)
        return nx ? 0 : 1;      // Redis answers OK and changes nothing
    if (nx && exists(dst))
        return 0;

    // The destination goes first whatever it held: RENAME replaces it outright
    // and does not answer WRONGTYPE for a destination of another type.
    del_replaced(dst);

    int64_t deadline_ms = -1;
    if (auto e = m_expiry.find(src); e != m_expiry.end())
    {
        deadline_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                          e->second.time_since_epoch()).count();
        m_expiry.erase(e);
    }
    const bool was_blessed = blessed(src);
    drop_lru(src);

    // Not refused for room, since RENAME has no answer for it: what grows is
    // the name, and it is charged.
    if (!move_one(m_data,   nullptr,         src, dst, false)
     && !move_one(m_lists,  &m_list_elems,   src, dst, false)
     && !move_one(m_sets,   &m_set_elems,    src, dst, false)
     && !move_one(m_hashes, &m_hash_fields,  src, dst, false)
     && !move_one(m_zsets,  &m_zset_members, src, dst, false)
     && !move_one(m_streams, nullptr,        src, dst, false)
     && !move_one(m_ext,     nullptr,        src, dst, false))
        return -2;

    // Its members' deadlines go with it.
    if (__builtin_expect(!m_mttl.empty(), 0))
        carry_member_ttls(src, dst, false);
    // The deadline travels with the key, which is what Redis does: renaming is
    // not a way to make an expiring key permanent.
    if (deadline_ms >= 0)
        m_expiry.insert_or_assign(std::string(dst),
            std::chrono::steady_clock::time_point(std::chrono::milliseconds(deadline_ms)));
    if (was_blessed) bless(dst, true);
    return 1;
}

int cache_store::copy_key(std::string_view src, std::string_view dst, bool replace)
{
    check_expiry(src);
    check_expiry(dst);
    if (!exists(src))
        return -2;
    if (src == dst)
        return 0;
    const bool taken = exists(dst);
    if (taken && !replace)
        return 0;
    // A stream's copy is rebuilt through its serialisation and sizes its blocks
    // afresh, so it may hold more heap than its source: 21 entries of 192 bytes
    // with the first one erased hold 4336 bytes and their copy 4624.  Admitted
    // for the source's cost, a COPY of one took the store past its limit; so
    // the copy is made first and admitted for what it holds.
    std::optional<stream_inner> stream_copy;
    if (auto it = m_streams.find(src); it != m_streams.end())
        stream_copy.emplace(it->second);
    // Refused for room before REPLACE deletes anything, answered apart from a
    // destination in the way because Redis refuses COPY with -OOM.
    if (m_max_memory != 0)
    {
        const size_t value = stream_copy ? entry_cost(dst, *stream_copy) - stored_string(dst) : value_cost(src);
        const size_t need  = new_key_cost(dst.size()) + value
                           + (m_expiry.count(src) ? expiry_entry_overhead : 0);
        const size_t freed = taken ? key_cost(dst) : 0;   // what REPLACE gives back
        if (need > freed && !check_memory(need - freed, src))
            return -3;
        // Eviction may have taken the destination, whose room was then counted twice.
        if (taken && !exists(dst) && !check_memory(need, src))
            return -3;
    }
    if (taken)
        del_replaced(dst);
    if (blessed(src)) bless(dst, true);
    if (stream_copy)
    {
        auto nit = m_streams.insert_or_assign(std::string(dst), std::move(*stream_copy)).first;
        track_add(entry_cost(nit->first, nit->second));
        touch_lru(dst);
    }
    else if (!move_one(m_data,   nullptr,         src, dst, true)
          && !move_one(m_lists,  &m_list_elems,   src, dst, true)
          && !move_one(m_sets,   &m_set_elems,    src, dst, true)
          && !move_one(m_hashes, &m_hash_fields,  src, dst, true)
          && !move_one(m_zsets,  &m_zset_members, src, dst, true)
          && !move_one(m_ext,    nullptr,         src, dst, true))
        return -2;
    // The deadline is copied too.  This first read "COPY copies the value, not
    // the deadline", which sounded right and is not what redis-server does --
    // the comparison in the test caught it: the copy came back with TTL -1
    // there and 500 in Redis.  A copy that outlives its original is a key that
    // never goes away.
    if (auto e = m_expiry.find(src); e != m_expiry.end())
        m_expiry.insert_or_assign(std::string(dst), e->second);
    if (__builtin_expect(!m_mttl.empty(), 0))
        carry_member_ttls(src, dst, true);
    return 1;
}

// The draws RANDOMKEY, SPOP and SRANDMEMBER make, one generator per thread.
static std::mt19937_64& sample_rng()
{
    static thread_local std::mt19937_64 rng{std::random_device{}()};
    return rng;
}

std::string_view cache_store::random_key() const
{
    // A type by its share of the keys, then a slot at random in its table, as Redis answers RANDOMKEY.
    const size_t total = m_data.size() + m_lists.size() + m_sets.size() + m_hashes.size() + m_zsets.size() +
                         m_streams.size() + m_ext.size();
    if (total == 0)
        return {};
    size_t r = static_cast<size_t>(sample_rng()() % total);
    std::string_view out;
    bool found = false;
    const auto pick = [&](const auto& t) {
        if (found)
            return;
        if (r >= t.size())
        {
            r -= t.size();
            return;
        }
        out = t.at_random(sample_rng())->first;
        found = true;
    };
    pick(m_data);
    pick(m_lists);
    pick(m_sets);
    pick(m_hashes);
    pick(m_zsets);
    pick(m_streams);
    pick(m_ext);
    return out;
}

// A steady_clock deadline as Unix milliseconds, against the two clocks read once by the caller.
static int64_t unix_deadline_ms(std::chrono::steady_clock::time_point deadline,
                                std::chrono::steady_clock::time_point now_steady,
                                std::chrono::system_clock::time_point now_wall)
{
    // Narrowed to milliseconds BEFORE the two clocks are added: a saturated
    // deadline is most of int64 in NANOseconds, and adding the wall clock's
    // own nanoseconds to it left int64 and answered a date in 1734.  The
    // narrowing is what fixes that; the guard behind it is about the clock's
    // period, which this file reads rather than assumes -- on a coarser
    // steady_clock the milliseconds would be most of int64 again.
    // Added in nanoseconds and only then cut to milliseconds: cutting each clock first lost the sub-millisecond
    // part twice, and PEXPIRETIME (and a snapshot reloaded) could answer one less than the PEXPIREAT that set it.
    const int64_t delta_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(deadline - now_steady).count();
    const int64_t wall_ns  = std::chrono::duration_cast<std::chrono::nanoseconds>(now_wall.time_since_epoch()).count();
    int64_t ns = 0;
    if (__builtin_expect(!__builtin_add_overflow(wall_ns, delta_ns, &ns), 1))
        return ns >= 0 ? ns / 1000000 : -((-ns + 999999) / 1000000);
    const auto delta_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                              deadline - now_steady).count();
    const auto now_ms   = std::chrono::duration_cast<std::chrono::milliseconds>(
                              now_wall.time_since_epoch()).count();
    int64_t ms = 0;
    if (__builtin_expect(__builtin_add_overflow(now_ms, delta_ms, &ms), 0))
        ms = std::numeric_limits<int64_t>::max();
    return ms;
}

int64_t cache_store::expire_time(std::string_view key, bool millis) const
{
    if (!exists(key))
        return -2;
    auto e = m_expiry.find(key);
    if (e == m_expiry.end())
        return -1;
    // m_expiry holds a steady_clock point, which has no epoch a client could
    // use, so it is turned back into wall time through the offset between the
    // two clocks measured now.
    // Seconds rounded as Redis rounds them, (ms + 500) / 1000, in unsigned arithmetic so 2^63 - 1 rounds up too.
    const auto rounded = [](int64_t ms) {
        return ms >= 0 ? static_cast<int64_t>((static_cast<uint64_t>(ms) + 500) / 1000) : (ms + 500) / 1000;
    };
    if (const int64_t u = far_unix_ms(e->second); u >= 0)
        return millis ? u : rounded(u);
    const int64_t ms = unix_deadline_ms(e->second, clock_now(),
                                        std::chrono::system_clock::now());
    return millis ? ms : rounded(ms);
}

// ─── Hashes ───

bool cache_store::hset(std::string_view key, std::string_view field, std::string_view val,
                       bool* created, bool keep_ttl)
{
    if (created) *created = false;
    check_expiry(key);
    auto it = m_hashes.find(key);
    if (it != m_hashes.end())
    {
        const size_t shape = shape_cost(it->second);
        std::string_view old;
        if (it->second.get(field, old))
        {
            // Overwriting a field has to clear the same bar as adding one,
            // which this path did not, so a 5-byte value could become 100 KB
            // against a configured 1200.
            if (__builtin_expect(m_max_memory != 0, 0))
            {
                const size_t held = stored_string(old.size()) + shape;
                const size_t want = stored_string(val.size()) + shape
                                  + field_growth(&it->second, field, val.size(), &old);
                if (want > held && !check_memory(want - held, key))
                    return false;
            }
            track_sub(stored_string(old.size()));
            it->second.set(field, val);
            track_add(stored_string(val.size()));
            // A field written anew forgets its deadline, as HSET's does in Redis.
            if (!keep_ttl)
                forget_member_ttl(key, field);
        }
        else
        {
            // Named so that eviction cannot take this hash, because `it` is
            // held across the call and the set below writes through it.
            if (!check_memory(stored_string(field.size()) + stored_string(val.size()) + hash_field_overhead
                              + field_growth(&it->second, field, val.size(), nullptr), key))
                return false;
            it->second.set(field, val);
            ++m_hash_fields;
            if (created) *created = true;
            track_add(stored_string(field.size()) + stored_string(val.size()));
            // A template hash keeps its fields in template order, as Redis switches it to the wider template.
            if (__builtin_expect(!m_mttl.empty(), 0) && is_template(key))
                template_order(it->second);
        }
        reshape(shape, shape_cost(it->second));
        touch_lru(key);
        return true;
    }

    if (has_type_conflict_for_hash(key))
        return false;

    if (!check_memory(stored_string(field.size()) + stored_string(val.size())
                      + new_key_cost(key.size()) + hash_field_overhead
                      + field_growth(nullptr, field, val.size(), nullptr), key))
        return false;

    auto nit = m_hashes.emplace(std::string(key), hash_inner{}).first;
    nit->second.set(field, val);
    ++m_hash_fields;
    if (created) *created = true;
    track_add(entry_cost(nit->first, nit->second));
    touch_lru(key);
    return true;
}

std::optional<std::string_view> cache_store::hget(std::string_view key, std::string_view field) const
{
    auto it = m_hashes.find(key);
    std::string_view out;
    if (it == m_hashes.end() || !it->second.get(field, out))
        return std::nullopt;
    return out;
}

bool cache_store::hdel(std::string_view key, std::string_view field)
{
    auto it = m_hashes.find(key);
    if (it == m_hashes.end())
        return false;

    std::string_view old;
    if (!it->second.get(field, old))
        return false;

    const size_t shape = shape_cost(it->second);
    track_sub(stored_string(field.size()) + stored_string(old.size()));
    it->second.erase(field);
    it->second.shrink_if_sparse();
    --m_hash_fields;
    reshape(shape, shape_cost(it->second));
    forget_member_ttl(key, field);

    if (it->second.empty())
    {
        track_sub(entry_cost(it->first, it->second));
        encoding_forget(it->first); m_hashes.erase(it);
        m_expiry.erase(std::string(key));
        drop_lru(key);
        if (__builtin_expect(!m_mttl.empty(), 0)) drop_member_ttls(key);
    }
    return true;
}

int cache_store::hlen(std::string_view key) const
{
    auto it = m_hashes.find(key);
    if (it == m_hashes.end())
        return 0;
    return static_cast<int>(it->second.size());
}

const hash_inner* cache_store::hash_ptr(std::string_view key) const
{
    auto it = m_hashes.find(key);
    if (it == m_hashes.end())
        return nullptr;
    return &it->second;
}

// ─── TTL / Expiry ───

// The deadline an absurd TTL means is "never" or "long gone", not a signed
// overflow -- the same saturation journal_mutation's deadline_of already does,
// moved to where the two interpreters actually arrive.  This clock counts
// nanoseconds, so `seconds(n)` multiplies by a billion: every TTL past ~9.2e9 s
// (or ~9.2e12 ms) wrapped the deadline into the PAST, and the key a client had
// just asked to keep longest was deleted on the spot.
static std::chrono::steady_clock::time_point saturating_deadline(int64_t n, int64_t ticks_per_unit)
{
    using clock = std::chrono::steady_clock;
    int64_t ticks = 0;
    int64_t at    = 0;
    const int64_t now = clock::now().time_since_epoch().count();
    if (__builtin_expect(__builtin_mul_overflow(n, ticks_per_unit, &ticks) ||
                         __builtin_add_overflow(now, ticks, &at), 0))
    {
        // "Never" is the clock's own far end, but "long gone" is one tick ago
        // rather than time_point::min(): the readers subtract this point from
        // now(), and min() would only move the overflow into get_pttl() and
        // expire_time().
        return n > 0 ? clock::time_point::max()
                     : clock::time_point(clock::duration(now)) - clock::duration(1);
    }
    return clock::time_point(clock::duration(at));
}

// The far end in whole milliseconds, under which the tags count down one millisecond each.
static constexpr int64_t far_end_ms = std::numeric_limits<int64_t>::max() / 1000000;

std::chrono::steady_clock::time_point cache_store::far_deadline(int64_t unix_ms)
{
    using clock = std::chrono::steady_clock;
    auto it = m_far_tag.find(unix_ms);
    if (it == m_far_tag.end())
    {
        // Tags no key holds any more are dropped once they outnumber the keys that could hold one.
        if (m_far_at.size() >= 1024 && m_far_at.size() > 2 * m_expiry.size())
        {
            std::unordered_set<int64_t> live;
            for (const auto& [k, tp] : m_expiry)
                if (const int64_t u = far_unix_ms(tp); u >= 0) live.insert(u);
            for (auto t = m_far_tag.begin(); t != m_far_tag.end();)
                if (live.count(t->first)) ++t;
                else
                {
                    m_far_at.erase(t->second);
                    t = m_far_tag.erase(t);
                }
        }
        if (m_far_next >= (int64_t{1} << 32)) m_far_next = 1;
        it = m_far_tag.emplace(unix_ms, m_far_next++).first;
        m_far_at[it->second] = unix_ms;
    }
    return clock::time_point(std::chrono::duration_cast<clock::duration>(std::chrono::milliseconds(far_end_ms - it->second)));
}

int64_t cache_store::far_unix_ms(std::chrono::steady_clock::time_point tp) const
{
    if (__builtin_expect(m_far_at.empty(), 1)) return -1;
    const int64_t ms = std::chrono::duration_cast<std::chrono::milliseconds>(tp.time_since_epoch()).count();
    if (ms <= far_end_ms - (int64_t{1} << 32)) return -1;
    auto it = m_far_at.find(far_end_ms - ms);
    return it == m_far_at.end() ? -1 : it->second;
}

int64_t cache_store::left_ms(std::chrono::steady_clock::time_point tp, std::chrono::steady_clock::time_point now) const
{
    if (const int64_t u = far_unix_ms(tp); __builtin_expect(u >= 0, 0))
        return u - std::chrono::duration_cast<std::chrono::milliseconds>(
                       std::chrono::system_clock::now().time_since_epoch()).count();
    return std::chrono::duration_cast<std::chrono::milliseconds>(tp - now).count();
}

// The unix millisecond `n` units from now, saturated at 2^63 - 1 as Redis's own arithmetic stops there.
static int64_t unix_ms_after(int64_t n, int64_t ms_per_unit)
{
    const int64_t now = std::chrono::duration_cast<std::chrono::milliseconds>(
                            std::chrono::system_clock::now().time_since_epoch()).count();
    int64_t d = 0, at = 0;
    if (__builtin_mul_overflow(n, ms_per_unit, &d) || __builtin_add_overflow(now, d, &at))
        return std::numeric_limits<int64_t>::max();
    return at;
}

std::chrono::steady_clock::time_point cache_store::deadline_loaded(std::chrono::steady_clock::time_point now,
                                                                   int64_t left, int64_t unix_ms)
{
    constexpr int64_t per_ms =
        std::chrono::duration_cast<std::chrono::steady_clock::duration>(std::chrono::milliseconds(1)).count();
    int64_t ticks = 0, at = 0;
    if (__builtin_expect(!__builtin_mul_overflow(left, per_ms, &ticks) &&
                             !__builtin_add_overflow(now.time_since_epoch().count(), ticks, &at), 1))
        return std::chrono::steady_clock::time_point(std::chrono::steady_clock::duration(at));
    return far_deadline(unix_ms >= 0 ? unix_ms : unix_ms_after(left, 1));
}

// Ticks of this clock in one second, read off the clock rather than assumed.
static_assert(std::chrono::steady_clock::duration::period::num == 1,
              "saturating_deadline computes ticks per second as the period's denominator");
static constexpr int64_t ticks_per_second = std::chrono::steady_clock::duration::period::den;
static constexpr int64_t ticks_per_milli  = ticks_per_second / 1000;

bool cache_store::set_expiry(std::string_view key, int64_t seconds)
{
    if (!exists(key))
        return false;

    auto tp = saturating_deadline(seconds, ticks_per_second);
    if (__builtin_expect(tp == std::chrono::steady_clock::time_point::max(), 0))
        tp = far_deadline(unix_ms_after(seconds, 1000));
    auto it = m_expiry.find(key);
    if (it != m_expiry.end())
        it->second = tp;
    else
        m_expiry.emplace(std::string(key), tp);
    return true;
}

int64_t cache_store::get_ttl(std::string_view key) const
{
    if (!exists(key))
        return -2;

    auto it = m_expiry.find(key);
    if (it == m_expiry.end())
        return -1;

    // Rounded, not truncated: duration_cast goes towards zero, so `SET k v EX
    // 1` answered 0 immediately and `EX 10` read as 9 after one millisecond.
    // Redis computes (ms + 500) / 1000, and a client treating TTL == 0 as
    // "expiring now" acted a whole second early against the old answer.
    // A deadline passed and not yet reaped is expiring now: below zero the answer would read as no expiry or no key.
    const auto ms = std::max<int64_t>(0, left_ms(it->second, clock_now()));
    return (ms + 500) / 1000;
}

bool cache_store::persist(std::string_view key)
{
    check_expiry(key);
    auto it = m_expiry.find(key);
    if (it == m_expiry.end())
        return false;
    m_expiry.erase(it);
    return true;
}

void cache_store::check_expiry(std::string_view key)
{
    // Fast early-out: most workloads have no TTLs at all
    if (__builtin_expect(m_expiry.empty(), 1))
    {
        if (__builtin_expect(m_mttl_live != 0, 0))
            expire_members(key, socketley::wall::now_ms(), false);
        return;
    }

    auto it = m_expiry.find(key);
    if (__builtin_expect(it == m_expiry.end() || clock_now() < it->second, 1))
    {
        // A key that stays may still have members past their own deadlines.
        if (__builtin_expect(m_mttl_live != 0, 0))
            expire_members(key, socketley::wall::now_ms(), false);
        return;
    }

    // Expired — remove from all containers
    m_expiry.erase(it);
    if (m_on_kexp) m_on_kexp(m_on_kexp_ctx, key);
    note_lazy(key, m_lazy.expire);
    drop_lru(key);
    drop_value(key);
}

std::vector<std::string> cache_store::sweep_expired()
{
    m_sweep_at = 0;
    std::vector<std::string> all;
    for (bool more = true; more;)
    {
        auto some = sweep_some_expired(more);
        all.insert(all.end(), std::make_move_iterator(some.begin()), std::make_move_iterator(some.end()));
    }
    return all;
}

void cache_store::settle_tables_now()
{
    m_data.shrink_if_sparse();
    m_lists.shrink_if_sparse();
    m_sets.shrink_if_sparse();
    m_hashes.shrink_if_sparse();
    m_zsets.shrink_if_sparse();
    m_streams.shrink_if_sparse();
    m_ext.shrink_if_sparse();
    m_expiry.shrink_if_sparse();
}

std::vector<std::string> cache_store::sweep_some_expired(bool& more)
{
    // At most a millisecond of the loop, or this many keys, a sweep: one over every key with a deadline held the loop
    // 26 ms at a million of them and 86 at five million, twice a second.  A read finds a key expired either way.
    constexpr auto budget = std::chrono::milliseconds(1);
    constexpr size_t keys_max = 10000;
    std::vector<std::string> expired;
    more = false;
    if (__builtin_expect(m_expiry.empty(), 1))
        return expired;

    const auto now = std::chrono::steady_clock::now();
    const size_t cap = m_expiry.bucket_count();
    if (m_sweep_epoch != m_expiry.scan_epoch() || m_sweep_at >= cap)
    {
        m_sweep_epoch = m_expiry.scan_epoch();
        m_sweep_at = 0;
    }
    size_t b = m_sweep_at;
    while (b < cap)
    {
        for (auto it = m_expiry.begin(b); it != m_expiry.end(b); ++it)
            if (now >= it->second)
                expired.emplace_back(it->first);
        ++b;
        if ((b & 4095) == 0 &&
            (expired.size() >= keys_max || std::chrono::steady_clock::now() - now >= budget))
            break;
    }
    m_sweep_at = b;
    more = b < cap;
    for (const auto& key : expired)
    {
        note_lazy(key, m_lazy.expire);
        del(key);
    }
    return expired;
}

// ─── The deadlines of hash fields and set members ───

void cache_store::put_member_ttl(std::string_view key, std::string_view m, int64_t at, bool mark, bool mark_only)
{
    auto it = m_mttl.find(key);
    if (it == m_mttl.end())
    {
        if (!mark || (at < 0 && !mark_only))
            return;
        it = m_mttl.try_emplace(key).first;
        track_add(stored_string(key));
    }
    if (mark_only)
        return;
    member_deadlines& d = it->second;
    // A deadline turns a template hash into an ordinary one, as Redis converts it.
    if (at >= 0) d.set_template(false);
    const int64_t before = d.next();
    const size_t  n0     = d.size();
    const int64_t was    = d.get(m);
    if (!d.set(m, at))
        return;
    if (auto h = m_hashes.find(key); h != m_hashes.end() && h->second.packed())
        listpackex_place(h->second, d, m, was, at);
    if (d.size() > n0) { ++m_mttl_members; track_add(stored_string(m)); }
    else if (d.size() < n0) { --m_mttl_members; track_sub(stored_string(m)); }
    const int64_t after = d.next();
    if (before != after)
    {
        const std::string_view k = it->first.view();
        if (before != member_deadlines::never) m_mttl_due.erase({ before, k });
        if (after != member_deadlines::never) m_mttl_due.emplace(after, k);
    }
    if (n0 == 0 && !d.empty()) ++m_mttl_live;
    else if (n0 != 0 && d.empty()) --m_mttl_live;
}

// Redis keeps a small hash whose fields have deadlines as one list, the fields with a deadline first by their
// deadlines and the others after them, and moves a field only when its new deadline breaks that order; the same order
// is kept here, so HGETALL lists the fields as Redis does.
void cache_store::listpackex_place(hash_inner& h, const member_deadlines& d, std::string_view f, int64_t was,
                                   int64_t at)
{
    std::vector<std::pair<std::string, std::string>> order;
    order.reserve(h.size());
    size_t i = h.size();
    for (const auto& [name, val] : h)
    {
        if (name == f) i = order.size();
        order.emplace_back(name, val);
    }
    if (i == order.size())
        return;
    const auto ttl = [&](size_t j) { return d.get(order[j].first); };
    const bool later = at < 0 || (was >= 0 && at > was);
    bool inplace;
    if (later)
    {
        const bool next = i + 1 < order.size();
        const int64_t adj = next ? ttl(i + 1) : -1;
        inplace = !next || adj < 0 || (at >= 0 && at <= adj);
    }
    else
    {
        const bool prev = i > 0;
        const int64_t adj = prev ? ttl(i - 1) : -1;
        inplace = !prev || (adj >= 0 && at >= adj);
    }
    if (inplace)
        return;
    auto moved = std::move(order[i]);
    order.erase(order.begin() + static_cast<std::ptrdiff_t>(i));
    size_t to = order.size();
    if (at >= 0)
        for (size_t j = 0; j < order.size(); ++j)
        {
            const int64_t t = ttl(j);
            if (t < 0 || t >= at) { to = j; break; }
        }
    order.insert(order.begin() + static_cast<std::ptrdiff_t>(to), std::move(moved));
    const size_t shape = shape_cost(h);
    hash_inner fresh;
    for (const auto& [name, val] : order) fresh.set(name, val);
    h = std::move(fresh);
    reshape(shape, shape_cost(h));
}

void cache_store::template_order(hash_inner& h)
{
    std::vector<std::pair<std::string, std::string>> order;
    order.reserve(h.size());
    for (const auto& [name, val] : h) order.emplace_back(name, val);
    std::stable_sort(order.begin(), order.end(), [](const auto& x, const auto& y) {
        if (x.first.size() != y.first.size()) return x.first.size() < y.first.size();
        return x.first < y.first;
    });
    hash_inner fresh;
    for (const auto& [name, val] : order) fresh.set(name, val);
    h = std::move(fresh);
}

void cache_store::drop_member_ttls(std::string_view key)
{
    auto it = m_mttl.find(key);
    if (it == m_mttl.end())
        return;
    const member_deadlines& d = it->second;
    if (!d.empty())
    {
        m_mttl_due.erase({ d.next(), it->first.view() });
        --m_mttl_live;
        m_mttl_members -= d.size();
        d.each([&](std::string_view m, int64_t) { track_sub(stored_string(m)); });
    }
    track_sub(stored_string(it->first.view()));
    m_mttl.erase(it);
}

void cache_store::carry_member_ttls(std::string_view src, std::string_view dst, bool keep)
{
    auto it = m_mttl.find(src);
    if (it == m_mttl.end())
        return;
    // Copied out first, since the insert below may rebuild the table the source sits in.
    member_deadlines d = it->second;
    if (!keep)
        drop_member_ttls(src);
    drop_member_ttls(dst);
    mark_member_ttl_capable(dst);
    d.each([&](std::string_view m, int64_t at) { put_member_ttl(dst, m, at, true); });
    if (d.is_template()) mark_template(dst);
}

size_t cache_store::member_ttl_cost(std::string_view key) const
{
    const member_deadlines* d = member_ttls(key);
    if (!d)
        return 0;
    size_t c = key_entry_overhead + stored_string(key) + d->size() * member_deadlines::per_member;
    d->each([&](std::string_view m, int64_t) { c += stored_string(m); });
    return c;
}

size_t cache_store::expire_members(std::string_view key, int64_t now, bool active)
{
    auto it = m_mttl.find(key);
    if (it == m_mttl.end() || it->second.next() >= now)
        return 0;
    std::vector<std::string> gone;
    it->second.each([&](std::string_view m, int64_t at) {
        if (at < now) gone.emplace_back(m);
    });
    // Owned, because the view may name the entry the last member's removal erases.
    const std::string k(key);
    const bool hash = m_hashes.find(k) != m_hashes.end();
    if (!hash && m_sets.find(k) == m_sets.end())
    {
        drop_member_ttls(k);
        return 0;
    }
    for (const auto& m : gone)
    {
        if (hash) hdel(k, m);
        else      srem(k, m);
        // A deadline whose member was already gone goes too, so the sweep cannot meet it again.
        forget_member_ttl(k, m);
    }
    const bool key_gone = hash ? m_hashes.find(k) == m_hashes.end() : m_sets.find(k) == m_sets.end();
    if (m_on_mexp)
        m_on_mexp(m_on_mexp_ctx, k, hash, gone, key_gone, active);
    return gone.size();
}

size_t cache_store::sweep_member_ttls(int64_t now, size_t budget, bool& more)
{
    size_t done = 0;
    more = false;
    while (!m_mttl_due.empty() && m_mttl_due.begin()->first < now)
    {
        if (done >= budget)
        {
            more = true;
            break;
        }
        done += expire_members(m_mttl_due.begin()->second, now, true);
    }
    return done;
}

std::vector<int64_t> cache_store::merged_member_ttls(char op, const std::string_view* keys, size_t n,
                                                     const std::vector<std::string>& members) const
{
    std::vector<const member_deadlines*> src;
    bool any = false;
    for (size_t i = 0; i < n; ++i)
    {
        src.push_back(member_ttls(keys[i]));
        any = any || (src.back() && !src.back()->empty() && (op != 'd' || i == 0));
    }
    std::vector<int64_t> out;
    if (!any)
        return out;
    out.assign(members.size(), member_deadlines::none);
    for (size_t j = 0; j < members.size(); ++j)
    {
        int64_t best = member_deadlines::none;
        for (size_t i = 0; i < (op == 'd' ? 1 : n); ++i)
        {
            if (!src[i]) continue;
            const int64_t at = src[i]->get(members[j]);
            if (at < 0) continue;
            // A source without a deadline is passed over: the member takes one of the deadlines the others give.
            if (best < 0 || (op == 'u' ? at > best : at < best)) best = at;
        }
        out[j] = best;
    }
    return out;
}

bool cache_store::set_expiry_ms(std::string_view key, int64_t ms)
{
    if (!exists(key))
        return false;

    auto tp = saturating_deadline(ms, ticks_per_milli);
    if (__builtin_expect(tp == std::chrono::steady_clock::time_point::max(), 0))
        tp = far_deadline(unix_ms_after(ms, 1));
    auto it = m_expiry.find(key);
    if (it != m_expiry.end())
        it->second = tp;
    else
        m_expiry.emplace(std::string(key), tp);
    return true;
}

bool cache_store::set_expiry_unix_ms(std::string_view key, int64_t unix_ms)
{
    if (!exists(key))
        return false;
    using clock = std::chrono::steady_clock;
    static_assert(std::is_same_v<clock::period, std::nano>, "the deadline below is counted in nanoseconds");
    // The wall clock's offset from this one is read once, in nanoseconds, so nothing is cut to a millisecond twice.
    const int64_t wall_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
                                std::chrono::system_clock::now().time_since_epoch()).count();
    const int64_t now = clock::now().time_since_epoch().count();
    int64_t target = 0, delta = 0, at = 0;
    clock::time_point tp;
    if (__builtin_mul_overflow(unix_ms, int64_t{1000000}, &target) || __builtin_add_overflow(target, 500000, &target) ||
        __builtin_sub_overflow(target, wall_ns, &delta) || __builtin_add_overflow(now, delta, &at))
        tp = far_deadline(unix_ms);
    else
        tp = clock::time_point(clock::duration(at));
    auto it = m_expiry.find(key);
    if (it != m_expiry.end())
        it->second = tp;
    else
        m_expiry.emplace(std::string(key), tp);
    return true;
}

cache_store::expire_result cache_store::expire_in(std::string_view key, int64_t n, bool millis, int64_t unix_ms)
{
    // An expired key does not exist, so it cannot be given a new deadline --
    // without this, EXPIRE on a key past its deadline but not yet swept
    // overwrote the deadline and brought the key back.
    check_expiry(key);
    if (!exists(key))
        return expire_result::no_such_key;

    // Redis deletes rather than refusing, and it is the same command either
    // way: `EXPIRE k 0` and `EXPIREAT k <yesterday>` differ only in who did
    // the subtraction.  del() takes the deadline with the value, which is what
    // keeps m_expiry from holding a name nothing answers to.
    if (n <= 0)
    {
        del(key);
        return expire_result::deleted;
    }

    if (unix_ms != INT64_MIN) set_expiry_unix_ms(key, unix_ms);
    else if (millis)          set_expiry_ms(key, n);
    else                      set_expiry(key, n);
    return expire_result::armed;
}

int64_t cache_store::get_pttl(std::string_view key) const
{
    if (!exists(key))
        return -2;

    auto it = m_expiry.find(key);
    if (it == m_expiry.end())
        return -1;

    // As get_ttl(): never below zero, where -1 and -2 mean something else.
    return std::max<int64_t>(0, left_ms(it->second, clock_now()));
}

// A key that is there and not past its deadline, read without expiring anything.
bool cache_store::live(std::string_view key) const
{
    if (!exists(key))
        return false;
    const auto it = m_expiry.find(key);
    return it == m_expiry.end() || left_ms(it->second, clock_now()) > 0;
}

void cache_store::key_sizes(key_size_bins& out) const
{
    const auto bin = [](uint64_t n) { return n == 0 ? 0 : 64 - __builtin_clzll(n); };
    for (const auto& kv : m_data) ++out.v[0][bin(kv.second.size())];
    for (const auto& kv : m_lists) ++out.v[1][bin(kv.second.size())];
    for (const auto& kv : m_sets) ++out.v[2][bin(kv.second.size())];
    for (const auto& kv : m_zsets) ++out.v[3][bin(kv.second.size())];
    for (const auto& kv : m_hashes) ++out.v[4][bin(kv.second.size())];
    for (const auto& kv : m_streams) ++out.v[5][bin(kv.second.size())];
}

int64_t cache_store::ttl_sample_ms(size_t n, size_t& seen) const
{
    seen = 0;
    int64_t sum = 0;
    const auto now = clock_now();
    const size_t cap = m_expiry.bucket_count();
    for (size_t b = 0; b < cap && seen < n; ++b)
        for (auto it = m_expiry.begin(b); it != m_expiry.end(b) && seen < n; ++it)
        {
            sum += std::max<int64_t>(0, std::chrono::duration_cast<std::chrono::milliseconds>(it->second - now).count());
            ++seen;
        }
    return sum;
}

// TTL asked check_expiry() and then get_ttl(), which probed the expiry map
// twice and the keyspace once and read the clock twice, on the one command a
// client polls.
int64_t cache_store::expire_then_pttl(std::string_view key)
{
    if (!m_expiry.empty())
    {
        auto it = m_expiry.find(key);
        if (it != m_expiry.end())
        {
            const auto now = clock_now();
            if (now >= it->second)
            {
                m_expiry.erase(it);
                if (m_on_kexp) m_on_kexp(m_on_kexp_ctx, key);
                note_lazy(key, m_lazy.expire);
                drop_lru(key);
                drop_value(key);
                return -2;
            }
            if (!exists(key))
                return -2;
            return left_ms(it->second, now);
        }
    }
    return exists(key) ? -1 : -2;
}

bool cache_store::setnx(std::string_view key, std::string_view value)
{
    encoding_forget(key);
    check_expiry(key);
    if (exists(key))
        return false;
    return set(key, value);
}

// A cursor over buckets rather than an offset, because an offset into an
// unordered_map both skips and duplicates and made a full scan quadratic --
// and what is still not guaranteed is a rehash mid-iteration, which restarts
// the map being walked and trades duplicates, which the contract allows, for a
// skip, which it does not.
// The cursor layout, in one place, because scan() and scan_values() hand each
// other cursors and two copies of a bit layout is two chances to disagree.
static inline uint64_t scan_cursor_pack(uint8_t map, size_t buckets, size_t bucket)
{
    return (static_cast<uint64_t>(map & 0x7u) << 55)
         | ((static_cast<uint64_t>(buckets) & 0x7FFFFF) << 32)
         | (static_cast<uint64_t>(bucket) & 0xFFFFFFFFu);
}

// One page of the string map, filtered on the VALUE a key holds.
//
// Only this map, because the other four hold no single value to match against:
// a list, set, hash or zset key can never satisfy a value predicate, so walking
// them is time spent to return nothing.
//
// And the page ends on keys EXAMINED where scan() ends on keys returned, which
// is the contract that matters here.  scan() can afford its rule because MATCH
// is usually broad; a value predicate is selective by construction, so under
// scan()'s rule one call would walk the whole map -- measured at 74 ms over
// 632,331 keys, and that is 74 ms with this shard answering nobody.
// A stored value read as a number, with the whole of it consumed.  "30" is
// thirty and "30kg" is not a number at all: from_chars would happily stop after
// the digits, and a range that matched "30kg" would be answering a question
// nobody asked.
static bool value_in_range(std::string_view sv,
                           const cache_store::scan_filter::value_range& r)
{
    if (sv.empty()) return false;
    double v = 0;
    const auto [ptr, ec] = std::from_chars(sv.data(), sv.data() + sv.size(), v);
    if (ec != std::errc{} || ptr != sv.data() + sv.size())
        return false;
    // from_chars reads "nan" as a number too, and NaN is false against every
    // comparison below -- so without this a value of "nan" falls inside every
    // range, including ones it is nowhere near.  Measured: `valuerange 100 200`
    // answered with it, and so did a FIELD query on an age of "nan".
    if (std::isnan(v))
        return false;
    if (r.lo_inclusive ? (v < r.lo) : (v <= r.lo)) return false;
    if (r.hi_inclusive ? (v > r.hi) : (v >= r.hi)) return false;
    return true;
}

// One page of a bucket-walked map, which is the shape all three scans have.
//
// `visit` is handed each entry; `page_full` is asked after each whole bucket and
// says whether this page has done enough.  What "enough" means is the caller's,
// and the two answers are not interchangeable: the plain walk ends on entries
// RETURNED, which is right while the pattern is broad, and the filtered walks end
// on entries EXAMINED, because a selective predicate under the other rule walks
// the whole map in one call -- 74 ms over 632,331 keys with the shard answering
// nobody.  Written once here because it had been written three times.
// What a cursor records of the table it walked, so a table whose entries have
// moved since is walked again; a key_table can move them and keep its size.
template <class Map>
static size_t scan_shape(const Map& map)
{
    if constexpr (requires { map.scan_epoch(); })
        return map.bucket_count() ^ (static_cast<size_t>(map.scan_epoch()) * 0x9E3779B1u);
    else
        return map.bucket_count();
}

template <class Map, class Visit, class Full>
static uint64_t walk_buckets(const Map& map, uint8_t map_index, size_t first_bucket,
                             Visit visit, Full page_full)
{
    const size_t nbuckets = map.bucket_count();
    size_t examined = 0;
    for (size_t b = first_bucket; b < nbuckets; ++b)
    {
        for (auto it = map.begin(b); it != map.end(b); ++it)
        {
            ++examined;
            visit(*it);
        }
        // Whole buckets and never half of one: a page boundary inside a bucket
        // would need an element index the cursor has no room for.
        if (page_full(examined) && b + 1 < nbuckets)
            return scan_cursor_pack(map_index, scan_shape(map), b + 1);
    }
    return 0;
}

// Where a walk of one map resumes, given a cursor that may name another map or a
// table that has been rehashed since.  Both answers are "start again": repeating
// keys is allowed by the contract and skipping them is not.
static size_t resume_bucket(uint64_t cursor, uint8_t want_map, size_t shape)
{
    if (cursor == 0) return 0;
    const uint8_t  in_map     = static_cast<uint8_t>((cursor >> 55) & 0x7u);
    const uint32_t in_buckets = static_cast<uint32_t>((cursor >> 32) & 0x7FFFFFu);
    const uint64_t in_bucket  = cursor & 0xFFFFFFFFu;
    if (in_map != want_map) return 0;
    return (in_buckets == (shape & 0x7FFFFF)) ? static_cast<size_t>(in_bucket) : 0;
}

// Whether one value satisfies one predicate's value tests.  The field is not
// looked at here: which value this is was decided by the caller, which is the
// only part the two walks disagree about.
static bool value_satisfies(std::string_view v,
                            const cache_store::scan_filter::predicate& p)
{
    if (p.value && *p.value != "*" && !socketley::glob_match(*p.value, v))
        return false;
    if (p.range && !value_in_range(v, *p.range))
        return false;
    return true;
}

// One page of the hash map, filtered on what named fields of each hash hold.
//
// This is the database question -- "which records have city = berlin" -- for the
// layout most records are actually stored in.  Answered from outside it is an
// HGET per hash key; answered here it is one probe of that hash's own field map,
// where the walk already is, and no round trip at all.
//
// The page is bounded by keys examined rather than keys returned, for the reason
// scan_values() gives: the predicate is selective by construction.
uint64_t cache_store::scan_hash_field(uint64_t cursor, std::string_view pattern,
                                      size_t count, std::vector<std::string_view>& out,
                                      const scan_filter& filter) const
{
    const bool match_all_keys = (pattern == "*");

    // Map three is the hash map; a cursor naming another one carries a bucket
    // index belonging to a different table.
    return walk_buckets(m_hashes, 3, resume_bucket(cursor, 3, scan_shape(m_hashes)),
        [&](const auto& e) {
            if (!match_all_keys && !socketley::glob_match(pattern, e.first))
                return;
            // EVERY predicate, which is what makes two of them a conjunction and
            // not a choice.  The first that fails ends it.
            std::string_view shown;
            for (size_t i = 0; i < filter.pred_count; i++)
            {
                const auto& p = filter.preds[i];
                // A hash without the field is not a hash whose field is empty,
                // so it does not match even a predicate that matches everything.
                std::string_view fv;
                if (!e.second.get(p.field ? *p.field : std::string_view{}, fv))
                    return;
                if (!value_satisfies(fv, p))
                    return;
                if (i == 0) shown = fv;
            }
            out.push_back(e.first);
            // The FIRST predicate's field, because that is the one the caller
            // named first and a reply cannot carry four values per key.
            if (filter.with_values)
                out.push_back(shown);
        },
        [&](size_t examined) { return examined >= count; });
}

uint64_t cache_store::scan_values(uint64_t cursor, std::string_view pattern,
                                  size_t count, std::vector<std::string_view>& out,
                                  const scan_filter& filter) const
{
    const bool match_all_keys = (pattern == "*");

    // A cursor naming another map came from a walk that was not this one -- an
    // iteration that changed its options midway -- and its bucket index means
    // nothing here.
    return walk_buckets(m_data, 0, resume_bucket(cursor, 0, scan_shape(m_data)),
        [&](const auto& e) {
            if (!match_all_keys && !socketley::glob_match(pattern, e.first))
                return;
            // A key has one value of its own, so more than one predicate on it
            // is more than one test of the same string.
            for (size_t i = 0; i < filter.pred_count; i++)
                if (!value_satisfies(e.second, filter.preds[i]))
                    return;
            out.push_back(e.first);
            if (filter.with_values)
                out.push_back(e.second);
        },
        [&](size_t examined) { return examined >= count; });
}

uint64_t cache_store::scan(uint64_t cursor, std::string_view pattern,
                            size_t count, std::vector<std::string_view>& out,
                            const scan_filter& filter) const
{
    // A field names the hash map, and a predicate or WITHVALUES without one
    // names the string map.  Either way a type filter that agrees adds nothing,
    // and one that disagrees was answered empty by the caller before it got here.
    if (filter.wants_hashes())
        return scan_hash_field(cursor, pattern, count, out, filter);
    if (filter.any_predicate() || filter.with_values)
        return scan_values(cursor, pattern, count, out, filter);

    // Not `pattern.empty() ||`: MATCH "" asks for the key that has no name,
    // and answering it with the whole keyspace is the opposite of the request.
    // Callers spell an absent MATCH as "*".
    bool match_all = (pattern == "*");
    auto match = [&](std::string_view k) -> bool {
        if (match_all) return true;
        return socketley::glob_match(pattern, k);
    };

    // The bucket count rides in the cursor so the next call can tell whether
    // the table it is resuming into is the one it left, truncated to 24 bits,
    // where a collision only misses a rehash.
    // Three bits for the map, not two: the fifth map needed one and the only
    // field with a bit to give is this bucket count, whose truncation is
    // already a tolerated approximation -- a collision here misses a rehash,
    // which is the same miss one bit fewer makes twice as often.
    const uint8_t  in_map     = static_cast<uint8_t>((cursor >> 55) & 0x7u);
    const uint32_t in_buckets = static_cast<uint32_t>((cursor >> 32) & 0x7FFFFFu);
    uint64_t       in_bucket  = cursor & 0xFFFFFFFFu;

    auto pack = scan_cursor_pack;

    // One map from `first_bucket` on, returning the cursor to resume with or 0
    // when this map is exhausted.
    // Ends on keys RETURNED and across the five maps together: `out` is what the
    // whole page has so far, not what this one map contributed.
    // A key past its deadline is gone to every reader, the sweep only not having reached it yet.
    const bool any_ttl = !m_expiry.empty();
    const auto now = any_ttl ? clock_now() : std::chrono::steady_clock::time_point{};
    auto live = [&](std::string_view k) -> bool {
        if (!any_ttl) return true;
        const auto e = m_expiry.find(k);
        return e == m_expiry.end() || now < e->second;
    };
    // A page also ends after ten times COUNT keys looked at, as Redis's does: a MATCH no key meets walked the whole
    // keyspace in one call.
    const size_t examine_cap = count > SIZE_MAX / 10 ? SIZE_MAX : count * 10;
    size_t examined = 0;
    auto walk = [&](const auto& map, uint8_t idx, size_t first_bucket) -> uint64_t {
        return walk_buckets(map, idx, first_bucket,
            [&](const auto& e) { ++examined; if (match(e.first) && live(e.first)) out.push_back(e.first); },
            [&](size_t) { return out.size() >= count || examined >= examine_cap; });
    };

    // The five in a fixed order, so a cursor names the same map on every call --
    // or exactly one of them when a type was asked for, because the type of a
    // key is the map it is in.
    const int type_map = filter.type_map;
    const uint8_t first_map = (type_map >= 0) ? static_cast<uint8_t>(type_map) : in_map;
    const uint8_t last_map  = (type_map >= 0) ? static_cast<uint8_t>(type_map) : scan_last_map;

    // A cursor already past the single map this walk may visit has nothing left
    // to do.  Without this the walk below would start that map again from the
    // top, which repeats keys -- allowed, but pointlessly.
    if (type_map >= 0 && in_map > static_cast<uint8_t>(type_map))
        return 0;

    for (uint8_t idx = first_map; idx <= last_map; ++idx)
    {
        size_t start = 0;
        if (idx == in_map && cursor != 0)
        {
            // A rehash between calls invalidates the bucket index, so this map
            // restarts -- the answer that cannot skip, and may repeat, which
            // the contract allows.
            const size_t now = (idx == 0 ? scan_shape(m_data)
                              : idx == 1 ? scan_shape(m_lists)
                              : idx == 2 ? scan_shape(m_sets)
                              : idx == 3 ? scan_shape(m_hashes)
                              : idx == 4 ? scan_shape(m_zsets)
                              : idx == 5 ? scan_shape(m_streams)
                                         : scan_shape(m_ext));
            start = (in_buckets == (now & 0x7FFFFF)) ? in_bucket : 0;
        }

        uint64_t next = 0;
        switch (idx)
        {
            case 0:  next = walk(m_data,   0, start); break;
            case 1:  next = walk(m_lists,  1, start); break;
            case 2:  next = walk(m_sets,   2, start); break;
            case 3:  next = walk(m_hashes, 3, start); break;
            case 4:  next = walk(m_zsets,  4, start); break;
            case 5:  next = walk(m_streams, 5, start); break;
            default:
                if (filter.ext_kind == 0)
                    next = walk(m_ext, 6, start);
                else
                    next = walk_buckets(m_ext, 6, start,
                        [&](const auto& e) {
                            ++examined;
                            if (e.second.p && static_cast<uint8_t>(e.second.p->kind()) == filter.ext_kind &&
                                match(e.first) && live(e.first))
                                out.push_back(e.first);
                        },
                        [&](size_t) { return out.size() >= count || examined >= examine_cap; });
                break;
        }
        if (next != 0)
            return next;

        // This map is done, and a full page resumes at the next map rather
        // than walking into it now.
        if (out.size() >= count && idx < last_map)
            return pack(static_cast<uint8_t>(idx + 1), 0, 0);
    }

    return 0;  // exhausted all keys
}

cache_store::incr_result cache_store::incr(std::string_view key, int64_t delta, int64_t& result)
{
    encoding_forget(key);
    check_expiry(key);

    // A key found here is a string, so the four cross-map probes are owed only
    // when it is not -- the shortcut set() already takes.
    int64_t val = 0;
    auto it = m_data.find(key);
    if (it != m_data.end())
    {
        auto [ptr, ec] = std::from_chars(it->second.data(), it->second.data() + it->second.size(), val);
        if (ec != std::errc{} || ptr != it->second.data() + it->second.size())
            return incr_result::not_an_integer;
    }
    else if (has_type_conflict_for_string(key))
        return incr_result::wrong_type;

    // Checked before the sum and not after it, because signed overflow is
    // undefined and there is no "after" to inspect: two INCRBY INT64_MAX in a
    // row answered -2, which is a counter a client believes.  incrbyfloat and
    // zincrby both refuse their own unrepresentable result already; this was
    // the arithmetic that did not.
    if (__builtin_expect(__builtin_add_overflow(val, delta, &val), 0))
        return incr_result::would_overflow;
    result = val;

    char buf[24];
    auto [end, ec2] = std::to_chars(buf, buf + sizeof(buf), val);
    std::string_view sv(buf, static_cast<size_t>(end - buf));

    if (it != m_data.end() && __builtin_expect(m_max_memory != 0 && sv.size() > it->second.size(), 0))
    {
        // The same bar SET has to clear, because a counter crossing the
        // small-string limit takes a 48-byte buffer rather than growing by a
        // digit.
        const size_t held = stored_string(it->second);
        const size_t want = rewritten_string(it->second, sv.size());
        if (want > held && !check_memory(want - held, key))
            return incr_result::out_of_memory;
        it = m_data.find(key);   // see set(): named to check_memory, but not trusted here
    }

    if (it != m_data.end())
    {
        track_sub(stored_string(it->second));
        it->second.assign(sv.data(), sv.size());
        track_add(stored_string(it->second));
    }
    else
    {
        if (!check_memory(stored_string(sv.size()) + new_key_cost(key.size()), key))
            return incr_result::out_of_memory;
        auto nit = m_data.emplace(std::string(key), std::string(sv)).first;
        track_add(entry_cost(nit->first, nit->second));
    }
    touch_lru(key);
    return incr_result::ok;
}

size_t cache_store::append(std::string_view key, std::string_view suffix)
{
    check_expiry(key);

    auto it = m_data.find(key);
    if (it != m_data.end())
    {
        if (__builtin_expect(m_max_memory != 0, 0))
        {
            // Refusing has to be visible, and what is asked for is the growth
            // of the allocation rather than the length of the suffix, because
            // libstdc++ doubles the buffer.
            const size_t held = stored_string(it->second);
            const size_t want = rewritten_string(it->second, it->second.size() + suffix.size());
            if (want > held && !check_memory(want - held, key))
                return append_denied;
            // check_memory() will not take the key it was named, so `it` is
            // still live, and re-acquired anyway.
            it = m_data.find(key);
        }

        if (it != m_data.end())
        {
            // Measured on both sides of the append rather than added as the
            // suffix length, because a string appended to in a loop holds up
            // to twice what its length says.
            track_sub(stored_string(it->second));
            it->second.append(suffix.data(), suffix.size());
            track_add(stored_string(it->second));
            touch_lru(key);
            encoding_raw(key);
            return it->second.size();
        }
        // Unreachable while check_memory() honours the key it is named, which
        // it did not: the append evicted the key it was appending to and
        // returned the suffix's length as success.
    }

    // Reached only with the key absent from m_data, which is the one case the
    // cross-map probes can still refuse.
    if (has_type_conflict_for_string(key))
        return append_wrong_type;

    if (!check_memory(stored_string(suffix.size()) + new_key_cost(key.size()), key))
        return append_denied;
    auto nit = m_data.emplace(std::string(key), std::string(suffix)).first;
    track_add(entry_cost(nit->first, nit->second));
    touch_lru(key);
    return nit->second.size();
}

size_t cache_store::strlen_key(std::string_view key) const
{
    auto it = m_data.find(key);
    if (it == m_data.end())
        return 0;
    return it->second.size();
}

bool cache_store::getset(std::string_view key, std::string_view newval, std::string& oldval)
{
    encoding_forget(key);
    check_expiry(key);

    // Same shortcut, and set() below finds the key a second time rather than
    // being handed an iterator it would have to trust across an eviction.
    auto it = m_data.find(key);
    if (it != m_data.end())
        oldval.assign(it->second);
    else
    {
        if (has_type_conflict_for_string(key))
            return false;
        oldval.clear();
    }
    return set(key, newval);
}

// ─── Strings, the range and float spellings ───

// The two ends resolved the way lrange resolves them, so one reading of a
// negative index serves every range command here.
static bool resolve_range(int64_t len, int64_t& start, int64_t& stop)
{
    if (start < 0) start += len;
    if (stop  < 0) stop  += len;
    if (start < 0) start = 0;
    if (stop >= len) stop = len - 1;
    return start <= stop && start < len && len > 0;
}

bool cache_store::getrange(std::string_view key, int64_t start, int64_t end,
                           std::string& out) const
{
    auto it = m_data.find(key);
    if (it == m_data.end())
        return false;
    // Redis 8 clamps an end before the start of the string to its first byte, unless both ends count from the back
    // and cross.
    const int64_t len = static_cast<int64_t>(it->second.size());
    int64_t s = start, e = end;
    out.clear();
    if (s < 0 && e < 0 && s > e)
        return true;
    if (s < 0) s = std::max<int64_t>(s + len, 0);
    if (e < 0) e = std::max<int64_t>(e + len, 0);
    if (e >= len) e = len - 1;
    // An empty range over a key that exists is still "".
    if (s > e || len == 0)
        return true;
    out.assign(it->second, static_cast<size_t>(s), static_cast<size_t>(e - s + 1));
    return true;
}

size_t cache_store::setrange(std::string_view key, size_t offset, std::string_view value)
{
    check_expiry(key);

    const size_t need = offset + value.size();

    // The offset is a client's number and this is the only place a result
    // length is computed from one.  Both writes below -- the construction and
    // the resize -- raise std::length_error above max_size(), nothing between
    // here and main() catches it, and the worker died: one command, no
    // password (this cache has no such mechanism), every connection on that
    // process gone with it.  `offset > need` is the wrap.
    //
    // max_size() was the wrong ceiling for the same sentence: it bounds what
    // the type can represent, so a length the type accepts and the machine
    // cannot raised std::bad_alloc instead of std::length_error and ended the
    // worker exactly as before.  Measured: `SETRANGE k 1000000000000000 x` on
    // an idle cache closed the connection and left the port refusing.
    if (__builtin_expect(offset > need || need > setrange_max_bytes, 0))
        return append_too_long;

    auto it = m_data.find(key);
    if (it == m_data.end())
    {
        if (has_type_conflict_for_string(key))
            return append_wrong_type;
        if (value.empty())
            return 0;   // Redis creates nothing for an empty write
        if (!check_memory(stored_string(need) + new_key_cost(key.size()), key))
            return append_denied;
        auto nit = m_data.emplace(std::string(key), std::string(need, '\0')).first;
        nit->second.replace(offset, value.size(), value);
        track_add(entry_cost(nit->first, nit->second));
        touch_lru(key);
        encoding_raw(key);
        return nit->second.size();
    }

    if (value.empty())
        return it->second.size();

    if (__builtin_expect(m_max_memory != 0 && need > it->second.size(), 0))
    {
        const size_t held = stored_string(it->second);
        const size_t want = rewritten_string(it->second, need);
        if (want > held && !check_memory(want - held, key))
            return append_denied;
        it = m_data.find(key);      // see set(): re-acquired rather than trusted
        if (it == m_data.end())
            return append_denied;
    }

    track_sub(stored_string(it->second));
    if (it->second.size() < need)
        it->second.resize(need, '\0');
    it->second.replace(offset, value.size(), value);
    track_add(stored_string(it->second));
    touch_lru(key);
    encoding_raw(key);
    return it->second.size();
}

bool cache_store::incrbyfloat(std::string_view key, long double delta, std::string& text)
{
    encoding_forget(key);
    check_expiry(key);

    // The same shortcut incr() takes, and for the same reason.
    long double val = 0;
    auto it = m_data.find(key);
    if (it != m_data.end())
    {
        if (!socketley::parse_ld(it->second, val)) return false;
    }
    else if (has_type_conflict_for_string(key))
        return false;

    val += delta;
    if (!std::isfinite(val))
        return false;   // Redis refuses NaN and infinity rather than storing them

    text = socketley::ld_text(val);

    // set() drops the deadline, which INCRBYFLOAT keeps.
    std::optional<std::chrono::steady_clock::time_point> deadline;
    if (auto eit = m_expiry.find(key); eit != m_expiry.end())
        deadline = eit->second;
    if (!set(key, text))
        return false;
    if (deadline)
        m_expiry.insert_or_assign(std::string(key), *deadline);
    return true;
}

bool cache_store::getdel(std::string_view key, std::string& out)
{
    check_expiry(key);
    auto it = m_data.find(key);
    if (it == m_data.end())
        return false;
    out = it->second;
    track_sub(entry_cost(it->first, it->second));
    encoding_forget(it->first); m_data.erase(it);
    m_expiry.erase(std::string(key));
    drop_lru(key);
    return true;
}

// ─── Lists, the positional spellings ───

int cache_store::lset(std::string_view key, int64_t idx, std::string_view val)
{
    check_expiry(key);
    auto it = m_lists.find(key);
    if (it == m_lists.end())
        return -1;
    auto& dq = it->second;
    if (idx < 0) idx += static_cast<int64_t>(dq.size());
    if (idx < 0 || idx >= static_cast<int64_t>(dq.size()))
        return -2;

    const size_t old_len = dq.at(static_cast<size_t>(idx)).size();
    const size_t shape   = shape_cost(dq);
    if (__builtin_expect(m_max_memory != 0, 0))
    {
        const size_t held = stored_string(old_len) + shape;
        const size_t want = stored_string(val.size())
                          + std::max(shape, shape_cost(dq.after_set(static_cast<size_t>(idx), val.size())));
        if (want > held && !check_memory(want - held, key))
            return -3;
        it = m_lists.find(key);
        if (it == m_lists.end() || idx >= static_cast<int64_t>(it->second.size()))
            return -1;
    }
    track_sub(stored_string(old_len));
    it->second.set(static_cast<size_t>(idx), val);
    track_add(stored_string(val.size()));
    reshape(shape, shape_cost(it->second));
    touch_lru(key);
    return 0;
}

int cache_store::lrem(std::string_view key, int64_t count, std::string_view val)
{
    check_expiry(key);
    auto it = m_lists.find(key);
    if (it == m_lists.end())
        return 0;
    auto& dq = it->second;

    int removed = 0;
    // Negated unsigned, since -INT64_MIN has no signed value.
    const size_t want = (count == 0) ? dq.size()
                                     : static_cast<size_t>(count < 0 ? 0 - static_cast<uint64_t>(count)
                                                                     : static_cast<uint64_t>(count));
    const size_t shape = shape_cost(dq);
    const size_t gone = dq.remove_matching(val, want, count < 0);
    removed = static_cast<int>(gone);
    m_list_elems -= gone;
    track_sub(stored_string(val.size()) * gone);
    reshape(shape, shape_cost(dq));

    // An empty list is not a key, the way an empty sorted set is not one here.
    if (dq.empty())
    {
        track_sub(entry_cost(it->first, it->second));
        encoding_forget(it->first); m_lists.erase(it);
        m_expiry.erase(std::string(key));
        drop_lru(key);
    }
    else if (removed > 0)
        touch_lru(key);
    return removed;
}

bool cache_store::ltrim(std::string_view key, int64_t start, int64_t stop)
{
    check_expiry(key);
    auto it = m_lists.find(key);
    if (it == m_lists.end())
        return true;     // trimming what is not there is not a failure
    auto& dq = it->second;

    int64_t s = start, e = stop;
    const bool keep = resolve_range(static_cast<int64_t>(dq.size()), s, e);
    if (!keep)
    {
        // entry_cost() is the elements too, which were once taken off here first.
        m_list_elems -= dq.size();
        track_sub(entry_cost(it->first, it->second));
        encoding_forget(it->first); m_lists.erase(it);
        m_expiry.erase(std::string(key));
        drop_lru(key);
        return true;
    }

    const size_t shape = shape_cost(dq);
    while (static_cast<int64_t>(dq.size()) > e + 1)
    { track_sub(stored_string(dq.back())); dq.pop_back(); --m_list_elems; }
    for (int64_t i = 0; i < s; ++i)
    { track_sub(stored_string(dq.front())); dq.pop_front(); --m_list_elems; }
    reshape(shape, shape_cost(dq));
    touch_lru(key);
    return true;
}

int cache_store::linsert(std::string_view key, bool before, std::string_view pivot,
                         std::string_view val)
{
    check_expiry(key);
    auto it = m_lists.find(key);
    if (it == m_lists.end())
        return 0;
    // The pivot first, so a list without it costs no other key its place, and room after.
    if (std::find(it->second.begin(), it->second.end(), pivot) == it->second.end())
        return -1;

    if (!check_memory(stored_string(val.size()) + list_elem_overhead
                      + push_growth(&it->second, val.size(), false), key))
        return linsert_refused;
    it = m_lists.find(key);
    if (it == m_lists.end())
        return 0;

    auto& dq = it->second;
    auto at = std::find(dq.begin(), dq.end(), pivot);
    if (at == dq.end())
        return -1;
    const size_t shape = shape_cost(dq);
    dq.insert(at.index() + (before ? 0 : 1), val);
    ++m_list_elems;
    track_add(stored_string(val.size()));
    reshape(shape, shape_cost(dq));
    touch_lru(key);
    return static_cast<int>(dq.size());
}

bool cache_store::lmove(std::string_view src, std::string_view dst,
                        bool from_head, bool to_head, std::string& out)
{
    check_expiry(src);
    if (src != dst) check_expiry(dst);

    auto sit = m_lists.find(src);
    if (sit == m_lists.end() || sit->second.empty())
        return false;

    // The destination must be a list or absent; a string there is a refusal
    // and NOT a pop, or the element would be gone with nowhere to be.
    const auto dfound = m_lists.find(dst);
    if (dfound == m_lists.end() && has_type_conflict_for_list(dst))
        return false;

    // Charged before the pop, for the same reason: a refusal after it would
    // have taken the element out of the queue and dropped it.
    const size_t head_len = (from_head ? sit->second.front() : sit->second.back()).size();
    const pin_source keep(*this, src);
    if (src != dst && !check_memory(stored_string(head_len) + new_key_cost(dst.size()) + list_elem_overhead
                                    + push_growth(dfound == m_lists.end() ? nullptr : &dfound->second,
                                                  head_len, to_head), dst))
        return false;
    sit = m_lists.find(src);
    if (sit == m_lists.end() || sit->second.empty())
        return false;

    const size_t shape = shape_cost(sit->second);
    if (from_head) sit->second.pop_front(out); else sit->second.pop_back(out);
    track_sub(stored_string(out.size()));
    --m_list_elems;
    reshape(shape, shape_cost(sit->second));

    // src == dst is a rotation, and the deque above is the one below: taken
    // before the source can be erased for being empty, which it is not.
    if (src == dst)
    {
        // Not refused for room, since the list holds no more than it did.
        const size_t turned = shape_cost(sit->second);
        if (to_head) sit->second.push_front(out); else sit->second.push_back(out);
        ++m_list_elems;
        track_add(stored_string(out.size()));
        reshape(turned, shape_cost(sit->second));
        touch_lru(src);
        return true;
    }

    if (sit->second.empty())
    {
        track_sub(entry_cost(sit->first, sit->second));
        encoding_forget(sit->first); m_lists.erase(sit);
        m_expiry.erase(std::string(src));
        drop_lru(src);
    }

    auto dit = m_lists.find(dst);
    if (dit == m_lists.end())
    {
        dit = m_lists.emplace(std::string(dst), list_inner{}).first;
        if (to_head) dit->second.push_front(out); else dit->second.push_back(out);
        ++m_list_elems;
        // The key's own bytes with it, which a new destination was never charged.
        track_add(entry_cost(dit->first, dit->second));
        touch_lru(dst);
        return true;
    }
    const size_t dshape = shape_cost(dit->second);
    if (to_head) dit->second.push_front(out); else dit->second.push_back(out);
    ++m_list_elems;
    track_add(stored_string(out.size()));
    reshape(dshape, shape_cost(dit->second));
    touch_lru(dst);
    return true;
}

// ─── Sets, the sampling spellings ───

// A member drawn alike for each, which keeps SPOP from walking every slot it emptied before.
static set_inner::const_iterator any_member(const set_inner& s)
{
    return s.at_random(sample_rng());
}

bool cache_store::spop(std::string_view key, std::string& out)
{
    check_expiry(key);
    auto it = m_sets.find(key);
    if (it == m_sets.end() || it->second.empty())
        return false;

    auto mit = any_member(it->second);
    out = *mit;
    const size_t shape = shape_cost(it->second);
    track_sub(stored_string(*mit));
    it->second.erase(mit);
    it->second.shrink_if_sparse();
    --m_set_elems;
    reshape(shape, shape_cost(it->second));
    forget_member_ttl(key, out);

    if (it->second.empty())
    {
        track_sub(entry_cost(it->first, it->second));
        encoding_forget(it->first); m_sets.erase(it);
        m_expiry.erase(std::string(key));
        drop_lru(key);
        if (__builtin_expect(!m_mttl.empty(), 0)) drop_member_ttls(key);
    }
    else
        touch_lru(key);
    return true;
}

bool cache_store::srandmember(std::string_view key, std::string& out) const
{
    auto it = m_sets.find(key);
    if (it == m_sets.end() || it->second.empty())
        return false;
    out = *any_member(it->second);
    return true;
}

// What a pattern is matched against, which is the element itself in a set and
// the field or member name in the other two.
static inline std::string_view scan_key_of(std::string_view s) { return s; }
template <typename E>
static inline std::string_view scan_key_of(const E& e) { return e.first; }

// ─── One collection, scanned ───
//
// The keyspace SCAN packs a map index beside the bucket count because it walks
// five maps; over one key there is no index, so the whole 24 bits of bucket
// count and 32 of bucket index are this collection's.  The count rides along
// for the same reason it does there: a resume can tell whether the table it is
// going back into is the one it left, and a rehash restarts rather than
// silently skipping half the elements.
template <typename Map, typename Emit>
// `emit` answers whether it kept the entry, which is what lets a caller filter
// on something the pattern cannot see -- a hash field's VALUE, where the pattern
// matches its name.  A page then ends on entries EXAMINED rather than kept, for
// the reason walk_buckets() gives: a selective predicate under the other rule
// walks the whole collection in one call.
static uint64_t scan_one_collection(const Map& map, uint64_t cursor,
                                    std::string_view pattern, size_t count, Emit emit,
                                    bool bound_by_examined = false)
{
    const bool match_all = (pattern == "*");   // see scan(): "" is a pattern
    const auto match = [&](std::string_view k) {
        return match_all
            || socketley::glob_match(pattern, k);
    };

    const uint32_t was_buckets = static_cast<uint32_t>((cursor >> 32) & 0xFFFFFFu);
    size_t         bucket      = static_cast<size_t>(cursor & 0xFFFFFFFFu);
    const size_t   nbuckets    = map.bucket_count();
    const size_t   shape       = scan_shape(map);

    // A table that has been rehashed under the caller is one this cursor
    // cannot resume into, so it starts again rather than reporting a slice.
    if (was_buckets != 0 && was_buckets != (shape & 0xFFFFFFu))
        bucket = 0;

    size_t emitted = 0, examined = 0;
    for (size_t b = bucket; b < nbuckets; ++b)
    {
        for (auto it = map.begin(b); it != map.end(b); ++it)
        {
            ++examined;
            if (match(scan_key_of(*it)) && emit(*it)) ++emitted;
        }

        // Whole buckets only: half of one would need an element index the
        // cursor has no room for.
        // Ten times COUNT looked at ends a page too, as in Redis, so a MATCH nothing meets is not one call over all.
        const size_t examine_cap = count > SIZE_MAX / 10 ? SIZE_MAX : count * 10;
        if ((bound_by_examined ? examined >= count : (emitted >= count || examined >= examine_cap)) &&
            b + 1 < nbuckets)
            return ((static_cast<uint64_t>(shape) & 0xFFFFFFu) << 32)
                 | (static_cast<uint64_t>(b + 1) & 0xFFFFFFFFu);
    }
    return 0;
}

uint64_t cache_store::hscan(std::string_view key, uint64_t cursor,
                            std::string_view pattern, size_t count,
                            std::vector<std::pair<std::string_view, std::string_view>>& out,
                            const std::string_view* value_pattern) const
{
    auto it = m_hashes.find(key);
    if (it == m_hashes.end()) return 0;
    const bool match_all_vals = (!value_pattern || *value_pattern == "*");
    return scan_one_collection(it->second, cursor, pattern, count,
        [&](const auto& e) {
            if (!match_all_vals && !socketley::glob_match(*value_pattern, e.second))
                return false;
            out.emplace_back(std::string_view(e.first), std::string_view(e.second));
            return true;
        },
        /*bound_by_examined=*/value_pattern != nullptr);
}

uint64_t cache_store::sscan(std::string_view key, uint64_t cursor,
                            std::string_view pattern, size_t count,
                            std::vector<std::string_view>& out) const
{
    auto it = m_sets.find(key);
    if (it == m_sets.end()) return 0;
    return scan_one_collection(it->second, cursor, pattern, count,
        [&out](const auto& e) { out.emplace_back(std::string_view(e)); return true; });
}

uint64_t cache_store::zscan(std::string_view key, uint64_t cursor,
                            std::string_view pattern, size_t count,
                            std::vector<std::pair<std::string_view, double>>& out) const
{
    auto it = m_zsets.find(key);
    if (it == m_zsets.end()) return 0;
    return scan_one_collection(it->second, cursor, pattern, count,
        [&out](const auto& e) { out.emplace_back(std::string_view(e.first), e.second); return true; });
}

// ─── Hashes, the field spellings ───

bool cache_store::hexists(std::string_view key, std::string_view field) const
{
    auto it = m_hashes.find(key);
    return it != m_hashes.end() && it->second.count(field) > 0;
}

cache_store::incr_result cache_store::hincrby(std::string_view key, std::string_view field,
                                              int64_t delta, int64_t& result)
{
    check_expiry(key);

    int64_t val = 0;
    auto it = m_hashes.find(key);
    if (it != m_hashes.end())
    {
        std::string_view cur;
        if (it->second.get(field, cur))
        {
            auto [ptr, ec] = std::from_chars(cur.data(), cur.data() + cur.size(), val);
            if (ec != std::errc{} || ptr != cur.data() + cur.size())
                return incr_result::not_an_integer;
        }
    }

    // The same guard incr() carries, and refused before the write for the same
    // reason: the field must be left as it was.
    if (__builtin_expect(__builtin_add_overflow(val, delta, &val), 0))
        return incr_result::would_overflow;
    result = val;

    char buf[24];
    auto [end, ec2] = std::to_chars(buf, buf + sizeof(buf), val);
    (void)ec2;
    if (hset(key, field, std::string_view(buf, static_cast<size_t>(end - buf)), nullptr, true))
        return incr_result::ok;
    // hset() refuses for room or for a key of another kind, which the key itself tells apart.
    const std::string_view held = type(key);
    return held == "none" || held == "hash" ? incr_result::out_of_memory : incr_result::wrong_type;
}

int cache_store::hsetnx(std::string_view key, std::string_view field, std::string_view val)
{
    check_expiry(key);
    auto it = m_hashes.find(key);
    if (it != m_hashes.end() && it->second.count(field))
        return 0;
    return hset(key, field, val) ? 1 : -1;
}

// ─── Sorted sets, by score rather than by rank ───

// Where a score range starts in the ordered view: the pair's second element
// orders equal scores, so an inclusive low end must sit before every member
// holding it and an exclusive one after all of them.
static zskiplist::const_iterator
score_lower(const zskiplist& ord, double min, bool incl)
{
    // The exclusive case used to be upper_bound({min, "\xff"}), which is only
    // right while no member begins with that byte.  Asking the list to skip a
    // SCORE cannot be fooled by a member's spelling.
    return ord.lower_bound_score(min, incl);
}

void cache_store::zrangebyscore(std::string_view key, double min, double max,
                                bool min_incl, bool max_incl, bool reverse,
                                std::vector<std::pair<std::string_view, double>>& out) const
{
    auto it = m_zsets.find(key);
    if (it == m_zsets.end())
        return;
    const auto& ord = it->second.order;

    for (auto e = score_lower(ord, min, min_incl); e != ord.end(); ++e)
    {
        if (e->first > max || (!max_incl && e->first == max))
            break;
        out.emplace_back(std::string_view(e->second), e->first);
    }
    if (reverse)
        std::reverse(out.begin(), out.end());
}

void cache_store::zrangebyscore(std::string_view key, double min, double max, bool min_incl, bool max_incl,
                                bool reverse, std::vector<std::pair<std::string_view, double>>& out, int64_t off,
                                int64_t cnt) const
{
    auto it = m_zsets.find(key);
    if (it == m_zsets.end() || off < 0)
        return;
    const auto& ord = it->second.order;
    const auto rank_of = [&](zskiplist::const_iterator e) {
        return e == ord.end() ? ord.size() : ord.rank(e->first, e->second);
    };
    const size_t from = rank_of(score_lower(ord, min, min_incl));
    const size_t to   = rank_of(score_lower(ord, max, !max_incl));
    if (to <= from || static_cast<uint64_t>(off) >= to - from)
        return;
    const size_t have = to - from - static_cast<size_t>(off);
    const size_t n = cnt < 0 ? have : std::min(have, static_cast<size_t>(cnt));
    // Forward from `off` past the first; reversed, the last `off` are skipped and the page read from its low end.
    const size_t first = reverse ? to - static_cast<size_t>(off) - n : from + static_cast<size_t>(off);
    auto e = ord.at(first);
    for (size_t i = 0; i < n && e != ord.end(); ++i, ++e)
        out.emplace_back(std::string_view(e->second), e->first);
    if (reverse)
        std::reverse(out.begin(), out.end());
}

size_t cache_store::zcount(std::string_view key, double min, double max,
                           bool min_incl, bool max_incl) const
{
    auto it = m_zsets.find(key);
    if (it == m_zsets.end())
        return 0;
    const auto& ord = it->second.order;
    // The ranks of the range's first member and of the first past it, as Redis's O(log n), where walking the range
    // cost a million steps for ZCOUNT z -inf +inf.
    const auto rank_of = [&](zskiplist::const_iterator e) {
        return e == ord.end() ? ord.size() : ord.rank(e->first, e->second);
    };
    const size_t from = rank_of(score_lower(ord, min, min_incl));
    const size_t to   = rank_of(score_lower(ord, max, !max_incl));
    return to > from ? to - from : 0;
}

bool cache_store::zpop(std::string_view key, bool highest, std::string& member, double& score)
{
    check_expiry(key);
    auto it = m_zsets.find(key);
    if (it == m_zsets.end() || it->second.empty())
        return false;

    auto e = highest ? std::prev(it->second.order.end()) : it->second.order.begin();
    score  = e->first;
    member = e->second;
    zrem(key, member);      // one removal path, so the empty-key rule lives once
    return true;
}

size_t cache_store::zremrangebyrank(std::string_view key, int64_t start, int64_t stop)
{
    check_expiry(key);
    auto it = m_zsets.find(key);
    if (it == m_zsets.end())
        return 0;

    int64_t s = start, e = stop;
    if (!resolve_range(static_cast<int64_t>(it->second.order.size()), s, e))
        return 0;

    // From the start's index, found by the spans, rather than walked to from the first member.
    std::vector<std::string> doomed;
    const auto& ord = it->second.order;
    auto m = ord.at(static_cast<size_t>(s));
    for (int64_t i = s; i <= e && m != ord.end(); ++i, ++m)
        doomed.emplace_back(m->second);
    for (const auto& m : doomed)
        zrem(key, m);
    return doomed.size();
}

size_t cache_store::zremrangebyscore(std::string_view key, double min, double max,
                                     bool min_incl, bool max_incl)
{
    check_expiry(key);
    auto it = m_zsets.find(key);
    if (it == m_zsets.end())
        return 0;

    std::vector<std::string> doomed;
    for (auto e = score_lower(it->second.order, min, min_incl);
         e != it->second.order.end(); ++e)
    {
        if (e->first > max || (!max_incl && e->first == max))
            break;
        doomed.emplace_back(e->second);
    }
    for (const auto& m : doomed)
        zrem(key, m);
    return doomed.size();
}

// A read that missed its own container has two possible answers, and until
// this existed every one of them gave the wrong one: GET on a list replied nil,
// which a caller reads as "not cached" and acts on.  Redis answers WRONGTYPE.
//
// The order is the cheap tests first, and every one is guarded by empty() --
// a cache holding only strings never touches the other four maps.
bool cache_store::holds_other_type(std::string_view key, char expect) const
{
    if (expect != 's' && !m_data.empty()   && m_data.count(key))   return true;
    if (expect != 'l' && !m_lists.empty()  && m_lists.count(key))  return true;
    if (expect != 't' && !m_sets.empty()   && m_sets.count(key))   return true;
    if (expect != 'h' && !m_hashes.empty() && m_hashes.count(key)) return true;
    if (expect != 'z' && !m_zsets.empty()  && m_zsets.count(key))  return true;
    if (expect != 'x' && !m_streams.empty() && m_streams.count(key)) return true;
    if (expect != 'e' && !m_ext.empty() && m_ext.count(key)) return true;
    return false;
}

// Beside type() deliberately: the two share a vocabulary, and a reader who
// changes one has to have the other on the same screen.
int cache_store::scan_map_of_type(std::string_view name)
{
    // The names are all letters, so ORing in 0x20 lowercases them and a caller
    // may spell the type however it likes.
    auto eq = [](std::string_view a, std::string_view lower) {
        if (a.size() != lower.size()) return false;
        for (size_t i = 0; i < a.size(); ++i)
            if (static_cast<char>(a[i] | 0x20) != lower[i]) return false;
        return true;
    };
    if (eq(name, "string")) return 0;
    if (eq(name, "list"))   return 1;
    if (eq(name, "set"))    return 2;
    if (eq(name, "hash"))   return 3;
    if (eq(name, "zset"))   return 4;
    if (eq(name, "stream")) return 5;
    if (const uint8_t k = ext_kind_of_name(name)) return 6 | (k << 8);
    return -1;
}

std::string_view cache_store::type(std::string_view key) const
{
    if (m_data.count(key)) return "string";
    if (!m_lists.empty() && m_lists.count(key)) return "list";
    if (!m_sets.empty() && m_sets.count(key)) return "set";
    if (!m_hashes.empty() && m_hashes.count(key)) return "hash";
    if (!m_zsets.empty()  && m_zsets.count(key))  return "zset";
    if (!m_streams.empty() && m_streams.count(key)) return "stream";
    if (!m_ext.empty())
        if (auto it = m_ext.find(key); it != m_ext.end() && it->second.p) return ext_type_name(it->second.p->kind());
    return "none";
}

void cache_store::keys(std::string_view pattern, std::vector<std::string_view>& out) const
{
    bool match_all = (pattern == "*");
    // As in scan(): a key past its deadline is listed by nobody.
    const bool any_ttl = !m_expiry.empty();
    const auto now = any_ttl ? clock_now() : std::chrono::steady_clock::time_point{};
    auto match = [&](std::string_view key) -> bool {
        if (any_ttl)
            if (const auto e = m_expiry.find(key); e != m_expiry.end() && now >= e->second)
                return false;
        if (match_all) return true;
        return socketley::glob_match(pattern, key);
    };

    for (const auto& [key, _] : m_data)
        if (match(key)) out.push_back(key);
    for (const auto& [key, _] : m_lists)
        if (match(key)) out.push_back(key);
    for (const auto& [key, _] : m_sets)
        if (match(key)) out.push_back(key);
    for (const auto& [key, _] : m_zsets)
        if (match(key)) out.push_back(key);
    for (const auto& [key, _] : m_hashes)
        if (match(key)) out.push_back(key);
    for (const auto& [key, _] : m_streams)
        if (match(key)) out.push_back(key);
    for (const auto& [key, _] : m_ext)
        if (match(key)) out.push_back(key);
}

// ─── General ───

namespace
{

// Keys and members past which a flush frees on a thread of its own: 200,000 keys freed here held the loop 100-165 ms.
constexpr size_t retire_floor = 4096;

struct garbage
{
    virtual ~garbage() = default;
};

// The one thread a process frees flushed stores on, started at the first and drained and joined at exit, so no store
// is left half freed for the leak checker or the next owner of the heap.
class reaper
{
public:
    // False when no thread can be had, and `g` is the caller's to free.
    bool take(std::unique_ptr<garbage>& g)
    {
        std::lock_guard<std::mutex> l(m_mu);
        if (!m_th.joinable())
        {
            try
            {
                m_th = std::thread([this] { run(); });
            }
            catch (const std::system_error&)
            {
                return false;
            }
        }
        m_q.push_back(std::move(g));
        m_cv.notify_one();
        return true;
    }

    ~reaper()
    {
        {
            std::lock_guard<std::mutex> l(m_mu);
            m_quit = true;
        }
        m_cv.notify_one();
        if (m_th.joinable())
            m_th.join();
    }

private:
    void run()
    {
        std::unique_lock<std::mutex> l(m_mu);
        for (;;)
        {
            m_cv.wait(l, [this] { return m_quit || !m_q.empty(); });
            if (m_q.empty())
                return;
            std::unique_ptr<garbage> g = std::move(m_q.front());
            m_q.pop_front();
            l.unlock();
            g.reset();
            l.lock();
        }
    }

    std::mutex                           m_mu;
    std::condition_variable              m_cv;
    std::deque<std::unique_ptr<garbage>> m_q;
    bool                                 m_quit{false};
    std::thread                          m_th;
};

reaper& the_reaper()
{
    static reaper r;
    return r;
}

// A value of retire_floor elements or more freed on the reaper's thread, as a flush's are: DEL of a set of a million
// members freed them on the loop.
template <class T>
void retire(T& v)
{
    static_assert(std::is_nothrow_move_constructible_v<T>, "a value moved to the reaper must not be copied instead");
    if (v.size() < retire_floor)
        return;
    struct held : garbage
    {
        T v;
        explicit held(T&& x) : v(std::move(x)) {}
    };
    std::unique_ptr<garbage> g = std::make_unique<held>(std::move(v));
    if (!the_reaper().take(g))
        g.reset();
}

}   // namespace


// The one place that knows every container a key can live in, and the one
// place that keeps the element counters straight while removing it.
//
// Three callers used to spell this chain out and TWO of them stopped at
// m_hashes.  A sorted set therefore survived its own expiry -- the deadline
// erased, the members kept, and TTL answering -1 for ever afterwards -- as
// soon as any read path reached the key before the 500 ms sweep did.
bool cache_store::drop_value(std::string_view key)
{
    if (__builtin_expect(!m_mttl.empty(), 0))
        drop_member_ttls(key);
    // Use transparent find + erase-by-iterator to avoid allocating std::string(key)
    if (auto it = m_data.find(key); it != m_data.end())
    {
        track_sub(entry_cost(it->first, it->second));
        encoding_forget(it->first); m_data.erase(it);
        return true;
    }
    if (auto it = m_lists.find(key); it != m_lists.end())
    {
        track_sub(entry_cost(it->first, it->second));
        m_list_elems -= it->second.size();
        retire(it->second);
        encoding_forget(it->first); m_lists.erase(it);
        return true;
    }
    if (auto it = m_sets.find(key); it != m_sets.end())
    {
        track_sub(entry_cost(it->first, it->second));
        m_set_elems -= it->second.size();
        retire(it->second);
        encoding_forget(it->first); m_sets.erase(it);
        return true;
    }
    if (auto it = m_hashes.find(key); it != m_hashes.end())
    {
        track_sub(entry_cost(it->first, it->second));
        m_hash_fields -= it->second.size();
        retire(it->second);
        encoding_forget(it->first); m_hashes.erase(it);
        return true;
    }
    if (auto it = m_zsets.find(key); it != m_zsets.end())
    {
        track_sub(entry_cost(it->first, it->second));
        m_zset_members -= it->second.size();
        retire(it->second);
        m_zsets.erase(it);
        return true;
    }
    if (auto it = m_streams.find(key); it != m_streams.end())
    {
        track_sub(entry_cost(it->first, it->second));
        m_streams.erase(it);
        return true;
    }
    if (auto it = m_ext.find(key); it != m_ext.end())
    {
        track_sub(entry_cost(it->first, it->second));
        m_ext.erase(it);
        return true;
    }
    return false;
}

bool cache_store::del(std::string_view key)
{
    if (auto eit = m_expiry.find(key); eit != m_expiry.end())
        m_expiry.erase(eit);

    drop_lru(key);
    return drop_value(key);
}

uint32_t cache_store::size_of_type(int map) const
{
    switch (map)
    {
        case 0:  return static_cast<uint32_t>(m_data.size());
        case 1:  return static_cast<uint32_t>(m_lists.size());
        case 2:  return static_cast<uint32_t>(m_sets.size());
        case 3:  return static_cast<uint32_t>(m_hashes.size());
        case 4:  return static_cast<uint32_t>(m_zsets.size());
        case 5:  return static_cast<uint32_t>(m_streams.size());
        case 6:  return static_cast<uint32_t>(m_ext.size());
        default: return 0;          // a name no type has holds no keys
    }
}

uint32_t cache_store::size() const
{
    return static_cast<uint32_t>(m_data.size() + m_lists.size() + m_sets.size()
                              + m_hashes.size() + m_zsets.size() + m_streams.size() + m_ext.size());
}

bool cache_store::exists(std::string_view key) const
{
    // Check m_data first — most keys are strings in typical workloads
    if (__builtin_expect(m_data.count(key) != 0, 1)) return true;
    if (!m_lists.empty() && m_lists.count(key)) return true;
    if (!m_sets.empty() && m_sets.count(key)) return true;
    if (!m_hashes.empty() && m_hashes.count(key)) return true;
    if (!m_zsets.empty() && m_zsets.count(key)) return true;
    if (!m_streams.empty() && m_streams.count(key)) return true;
    if (!m_ext.empty() && m_ext.count(key)) return true;
    return false;
}

// ─── Persistence ───

size_t cache_store::rdb_snapshot(std::string& out) const
{
    namespace rdb = socketley::rdb;
    // A hash or set that can hold field or member deadlines goes in Redis's own form for them, which a Redis from
    // 7.4 (hashes, RDB 12) or 8.12 (sets, RDB 17) loads; with none, version 9 lets Redis 5 and later load the file.
    int version = 9;
    if (!m_mttl.empty())
    {
        for (const auto& [k, h] : m_hashes)
            if (member_ttls(k)) { version = 12; break; }
        for (const auto& [k, s] : m_sets)
            if (member_ttls(k)) { version = 17; break; }
    }
    rdb::header(out, version);
    rdb::aux(out, "redis-ver", "8.12.2");
    rdb::aux(out, "redis-bits", "64");
    rdb::select_db(out, 0);
    rdb::resize_db(out, m_data.size() + m_lists.size() + m_sets.size() + m_hashes.size() + m_zsets.size(),
                   m_expiry.size());
    const auto key = [&](rdb::type t, std::string_view k) {
        const int64_t at = expire_time(k, true);
        if (at >= 0) rdb::expire_ms(out, at);
        rdb::key(out, t, k);
    };
    for (const auto& [k, v] : m_data)
    {
        key(rdb::type_string, k);
        rdb::put_string(out, v);
    }
    for (const auto& [k, l] : m_lists)
    {
        key(rdb::type_list, k);
        rdb::put_len(out, l.size());
        for (const auto& v : l) rdb::put_string(out, v);
    }
    // The value in the form DUMP gives it, its type byte put before the key as a file record has it.
    std::string v;
    const auto timed = [&](std::string_view k) {
        if (version == 9 || !member_ttls(k)) return false;
        v.clear();
        // A template hash has no deadlines to carry and stays in the plain form below.
        if (!rdb_value(k, v, true) || v[0] == rdb::t_hash_tmpl_lp || v[0] == rdb::t_hash_tmpl_array)
            return false;
        const int64_t at = expire_time(k, true);
        if (at >= 0) rdb::expire_ms(out, at);
        out.push_back(v[0]);
        rdb::put_string(out, k);
        out.append(v, 1);
        return true;
    };
    for (const auto& [k, m] : m_sets)
    {
        if (timed(k)) continue;
        key(rdb::type_set, k);
        rdb::put_len(out, m.size());
        for (const auto& v : m) rdb::put_string(out, v);
    }
    for (const auto& [k, h] : m_hashes)
    {
        if (timed(k)) continue;
        key(rdb::type_hash, k);
        rdb::put_len(out, h.size());
        for (const auto& [f, v] : h)
        {
            rdb::put_string(out, f);
            rdb::put_string(out, v);
        }
    }
    for (const auto& [k, z] : m_zsets)
    {
        key(rdb::type_zset_2, k);
        rdb::put_len(out, z.order.size());
        for (const auto& [score, member] : z.order)
        {
            rdb::put_string(out, member);
            rdb::put_double(out, score);
        }
    }
    rdb::eof(out);
    return m_streams.size() + m_ext.size();
}

void cache_store::dump_commands(std::string& buf) const
{
    dump_commands(buf, 0, 1);
}

void cache_store::dump_commands(std::string& buf, uint32_t shard_i, uint32_t shard_n) const
{
    // Every record below names its key first, so the key is the record's owner; a key not ours is skipped whole.
    const auto theirs = [shard_i, shard_n](std::string_view key) {
        return shard_n > 1 && cache_shard_of(key, shard_n) != shard_i;
    };
    // ─── A VALUE MAY CONTAIN THE SEPARATOR ──────────────────────────────────
    // Framed by the same rule as the live replication path, so a value with a
    // newline in it does not end the command -- and a dataset without newlines
    // produces a byte-for-byte identical stream.
    std::string cmd;
    const auto emit = [&buf, &cmd]() {
        if (ipc_frame::needs_frame(cmd))
            buf += ipc_frame::encode(cmd);
        else
        {
            buf.append(cmd);
            buf.push_back('\n');
        }
        cmd.clear();
    };

    // Strings
    for (const auto& [key, val] : m_data)
    {
        if (theirs(key))
            continue;
        cmd.append("set ");
        cmd.append(key);
        cmd.push_back(' ');
        cmd.append(val);
        emit();
    }

    // Lists (emit rpush to preserve order)
    for (const auto& [key, deq] : m_lists)
    {
        if (theirs(key))
            continue;
        for (const auto& val : deq)
        {
            cmd.append("rpush ");
            cmd.append(key);
            cmd.push_back(' ');
            cmd.append(val);
            emit();
        }
    }

    // Sets
    for (const auto& [key, members] : m_sets)
    {
        if (theirs(key))
            continue;
        for (const auto& member : members)
        {
            cmd.append("sadd ");
            cmd.append(key);
            cmd.push_back(' ');
            cmd.append(member);
            emit();
        }
    }

    // Hashes
    for (const auto& [key, fields] : m_hashes)
    {
        if (theirs(key))
            continue;
        for (const auto& [field, val] : fields)
        {
            cmd.append("hset ");
            cmd.append(key);
            cmd.push_back(' ');
            cmd.append(field);
            cmd.push_back(' ');
            cmd.append(val);
            emit();
        }
    }

    // Sorted sets, which this walk did not have and every follower therefore
    // started without -- silently, because the live stream carried the zadds
    // that came after and only the leader's existing ones went missing.
    for (const auto& [key, z] : m_zsets)
    {
        if (theirs(key))
            continue;
        for (const auto& [score, member] : z.order)
        {
            cmd.append("zadd ");
            cmd.append(key);
            cmd.push_back(' ');
            // Whole scores print as integers, which is what the text
            // interpreter reads back without a rounding step.
            if (score < 9.2e18 && score > -9.2e18
                && score == static_cast<double>(static_cast<int64_t>(score)))
                cmd.append(std::to_string(static_cast<int64_t>(score)));
            else
            {
                char sb[40];
                const int n = std::snprintf(sb, sizeof(sb), "%.17g", score);
                if (n > 0) cmd.append(sb, static_cast<size_t>(n));
            }
            cmd.push_back(' ');
            cmd.append(member);
            emit();
        }
    }

    // Streams, as the records their writes replicate as: the entries, the
    // counters XSETID carries, and every group with its consumers and pending
    // entries, with the empty stream made by XADD MAXLEN 0 as Redis's own
    // rewrite makes it.
    for (const auto& [key, st] : m_streams)
    {
        if (theirs(key))
            continue;
        const auto record = [&](std::initializer_list<std::string_view> a) {
            cmd.append("xapply ");
            cmd.append(key);
            cmd.push_back(' ');
            stream_args_encode(cmd, a.begin(), a.size());
            emit();
        };
        std::vector<std::string_view> xa;
        std::string ids;
        st.walk({}, stream_id::max(), false, [&](const stream_inner::entry& e) {
            xa.assign({ "XADD", std::string_view(key) });
            ids = e.id.str();
            xa.push_back(ids);
            e.each([&](std::string_view f, std::string_view v) { xa.push_back(f); xa.push_back(v); });
            cmd.append("xapply ");
            cmd.append(key);
            cmd.push_back(' ');
            stream_args_encode(cmd, xa.data(), xa.size());
            emit();
            return true;
        });
        if (st.empty())
            record({ "XADD", key, "MAXLEN", "0", "0-1", "x", "y" });
        const std::string last = st.last_id().str(), maxdel = st.max_deleted().str(),
                          added = std::to_string(st.entries_added());
        record({ "XSETID", key, last, "ENTRIESADDED", added, "MAXDELETEDID", maxdel });
        if (const stream_log::idmp_state* im = st.idmp_view())
        {
            const std::string d = std::to_string(im->duration_s), m = std::to_string(im->maxsize);
            record({ "XCFGSET", key, "IDMP-DURATION", d, "IDMP-MAXSIZE", m });
            for (const auto& [pid, pr] : im->producers)
                for (const stream_log::idmp_item& it : pr.order)
                {
                    stream_log::entry e;
                    if (!st.find(it.id, e)) continue;
                    const std::string idt = it.id.str();
                    record({ "XIDMPRECORD", key, pid, it.iid, idt });
                }
        }
        if (!st.groups()) continue;
        for (const auto& [gname, g] : *st.groups())
        {
            const std::string gl = g.last.str(), er = std::to_string(g.entries_read);
            record({ "XGROUP", "CREATE", key, gname, gl, "ENTRIESREAD", er });
            for (const auto& [cname, c] : g.consumers)
            {
                const std::string seen = std::to_string(c.seen_ms), active = std::to_string(c.active_ms);
                record({ "XCONSUMER", key, gname, cname, seen, active });
            }
            // In delivery order, so the follower's order is the same; a released entry is recorded as one.
            bool released = g.t_nacked != nullptr;
            for (const stream_log::nack* n = g.t_head; n; n = n->t_next)
            {
                const std::string idt = n->id.str(), when = std::to_string(n->delivery_ms),
                                  count = std::to_string(n->count);
                if (released)                record({ "XNACK", key, gname, "", idt, "0", count, "RELEASED" });
                else if (n->owner)           record({ "XNACK", key, gname, n->owner->name, idt, when, count });
                if (n == g.t_nacked) released = false;
            }
        }
    }

    // The module types, each as the RESTORE of its DUMP payload, marked whole so a series keeps its rules and source.
    for (const auto& [key, v] : m_ext)
    {
        if (theirs(key))
            continue;
        std::string payload;
        dump_value(v, payload, true);
        const std::string_view a[] = { "RESTORE", key, "0", payload, "REPLACE", cache_restore_whole };
        cmd.append("rapply ");
        cmd.append(key);
        cmd.push_back(' ');
        stream_args_encode(cmd, a, 6);
        emit();
    }

    // Blessed keys, each as the BLESS SET that marked it.
    for (const auto& key : m_blessed)
    {
        if (theirs(key))
            continue;
        const std::string_view a[] = { "BLESS", "SET", key, "NO-EVICT" };
        cmd.append("rapply ");
        cmd.append(key);
        cmd.push_back(' ');
        stream_args_encode(cmd, a, 4);
        emit();
    }

    // FUNCTION's libraries, as the RESTORE of their DUMP, once (by the first shard's copy).
    if (!functions_blob.empty() && shard_i == 0)
    {
        const std::string_view a[] = { "FUNCTION", "RESTORE", functions_blob, "FLUSH" };
        cmd.append("rapply - ");
        stream_args_encode(cmd, a, 4);
        emit();
    }

    // Each hash field's and set member's deadline, as the HPEXPIREAT or SPEXPIREAT that gives it.
    for (const auto& [k, d] : m_mttl)
    {
        const std::string_view key = k.view();
        if (theirs(key) || d.empty())
            continue;
        const bool hash = m_hashes.find(key) != m_hashes.end();
        d.each([&](std::string_view m, int64_t at) {
            const std::string when = std::to_string(at);
            const std::string_view a[] = { hash ? "HPEXPIREAT" : "SPEXPIREAT", key, when,
                                           hash ? "FIELDS" : "MEMBERS", "1", m };
            cmd.append("rapply ");
            cmd.append(key);
            cmd.push_back(' ');
            stream_args_encode(cmd, a, 6);
            emit();
        });
    }

    // ─── TTLs, as Unix milliseconds ─────────────────────────────────────────
    // pexpireat rather than a remaining time, because a remaining time arrived
    // late by the whole transit and a millisecond of truncation, and the
    // follower's PEXPIRETIME then answered other than the leader's.
    auto now = std::chrono::steady_clock::now();
    const auto wall_now = std::chrono::system_clock::now();
    for (const auto& [key, tp] : m_expiry)
    {
        if (theirs(key))
            continue;
        if (left_ms(tp, now) > 0)
        {
            const int64_t far = far_unix_ms(tp);
            cmd.append("pexpireat ");
            cmd.append(key);
            cmd.push_back(' ');
            cmd.append(std::to_string(far >= 0 ? far : unix_deadline_ms(tp, now, wall_now)));
            emit();
        }
        else
        {
            // A key past its deadline that was not swept yet is dumped as gone.
            cmd.append("del ");
            cmd.append(key);
            emit();
        }
    }
}

static constexpr char MAGIC_V2[4] = {'S', 'K', 'V', '2'};

// An expiry flag of 1 is the remaining time at the save, which is what every
// dump before this one wrote; 2 is the deadline in wall-clock milliseconds.
static constexpr uint8_t expiry_absolute = 2;

static int64_t expiry_left_ms(uint8_t flag, int64_t v, int64_t wall_now_ms)
{
    return flag == expiry_absolute ? v - wall_now_ms : v;
}

// Append-only: an older build reads a dump it does not know the types in,
// which is why a new one goes on the end and never in the middle.
enum : uint8_t { TYPE_STRING = 0, TYPE_LIST = 1, TYPE_SET = 2, TYPE_HASH = 3,
                 TYPE_ZSET = 4, TYPE_STREAM = 5, TYPE_EXT = 6, TYPE_BLESS = 7, TYPE_MTTL = 8 };

void cache_store::adopt_owned(cache_store& other, uint32_t shard_index,
                              uint32_t shard_count)
{
    const auto mine = [&](std::string_view k) {
        return cache_shard_of(k, shard_count) == shard_index;
    };

    // The deadline moves with the key, and it is read BEFORE the key is moved
    // out of `other` — after the move the string is gone and the lookup would
    // be against an empty key.
    const auto carry_expiry = [&](std::string_view k) {
        const auto e = other.m_expiry.find(k);
        if (e != other.m_expiry.end())
            m_expiry[k] = e->second;
    };

    for (auto it = other.m_data.begin(); it != other.m_data.end(); ++it)
        if (mine(it->first))
        {
            carry_expiry(it->first);
            adopt_loaded_string(std::string(it->first), std::move(it->second));
        }

    for (auto it = other.m_lists.begin(); it != other.m_lists.end(); ++it)
        if (mine(it->first))
        {
            carry_expiry(it->first);
            adopt_loaded_list(std::string(it->first), std::move(it->second));
        }

    for (auto it = other.m_sets.begin(); it != other.m_sets.end(); ++it)
        if (mine(it->first))
        {
            carry_expiry(it->first);
            adopt_loaded_set(std::string(it->first), std::move(it->second));
        }

    for (auto it = other.m_hashes.begin(); it != other.m_hashes.end(); ++it)
        if (mine(it->first))
        {
            carry_expiry(it->first);
            adopt_loaded_hash(std::string(it->first), std::move(it->second));
        }

    for (auto it = other.m_zsets.begin(); it != other.m_zsets.end(); ++it)
        if (mine(it->first))
        {
            carry_expiry(it->first);
            adopt_loaded_zset(std::string(it->first), std::move(it->second));
        }

    for (auto it = other.m_streams.begin(); it != other.m_streams.end(); ++it)
        if (mine(it->first))
        {
            carry_expiry(it->first);
            adopt_loaded_stream(std::string(it->first), std::move(it->second));
        }

    for (auto it = other.m_ext.begin(); it != other.m_ext.end(); ++it)
        if (mine(it->first))
        {
            carry_expiry(it->first);
            adopt_loaded_ext(std::string(it->first), std::move(it->second));
        }
    for (const auto& k : other.m_blessed)
        if (mine(k)) bless(k, true);
    for (const auto& [k, d] : other.m_mttl)
        if (mine(k))
        {
            const std::string_view key = k.view();
            mark_member_ttl_capable(key);
            d.each([&](std::string_view m, int64_t at) { set_member_ttl(key, m, at); });
            if (d.is_template()) mark_template(key);
        }
}

bool cache_store::save(std::string_view path, std::string_view prefix) const
{
    if (!save_v2(path, prefix))
        return false;
    // The libraries ride in a file of their own, written as the dump is: a temporary name, then a rename.
    const std::string side = std::string(path) + ".functions";
    if (functions_blob.empty())
    {
        unlink(side.c_str());
        return true;
    }
    const std::string tmp = side + ".tmp";
    unlink(tmp.c_str());
    const int fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0) return false;
    size_t done = 0;
    while (done < functions_blob.size())
    {
        const ssize_t n = write(fd, functions_blob.data() + done, functions_blob.size() - done);
        if (n <= 0) { close(fd); unlink(tmp.c_str()); return false; }
        done += static_cast<size_t>(n);
    }
    const bool ok = fsync(fd) == 0;
    close(fd);
    if (!ok || rename(tmp.c_str(), side.c_str()) != 0) { unlink(tmp.c_str()); return false; }
    return true;
}

// The libraries saved beside the dump at `path`, none when there is no such file.
static void load_functions_beside(std::string_view path, std::string& blob, uint64_t& gen)
{
    blob.clear();
    ++gen;
    std::ifstream f(std::string(path) + ".functions", std::ios::binary);
    if (f) blob.assign(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
}

bool cache_store::save_v2(std::string_view path, std::string_view prefix) const
{
    std::string tmp_path = std::string(path) + ".tmp";

    // Phase 1: Calculate total file size
    size_t total_size = prefix.size() + 4;  // caller's header, then MAGIC_V2

    auto entry_overhead = [&](std::string_view key) -> size_t {
        // type(1) + key_len(4) + key + expiry_flag(1) [+ deadline_ms(8)]
        size_t sz = 1 + 4 + key.size() + 1;
        auto eit = m_expiry.find(key);
        if (eit != m_expiry.end()) sz += 8;
        return sz;
    };

    auto string_size = [](std::string_view s) -> size_t { return 4 + s.size(); };

    for (const auto& [key, value] : m_data)
        total_size += entry_overhead(key) + string_size(value);

    for (const auto& [key, deq] : m_lists)
    {
        total_size += entry_overhead(key) + 4;
        for (const auto& elem : deq) total_size += string_size(elem);
    }

    for (const auto& [key, s] : m_sets)
    {
        total_size += entry_overhead(key) + 4;
        for (const auto& member : s) total_size += string_size(member);
    }

    for (const auto& [key, h] : m_hashes)
    {
        total_size += entry_overhead(key) + 4;
        for (const auto& [field, val] : h) total_size += string_size(field) + string_size(val);
    }

    // A score rides as its eight raw bytes, like every u32 in this file: the
    // dump is native and carries a fingerprint that says so.
    for (const auto& [key, z] : m_zsets)
    {
        total_size += entry_overhead(key) + 4;
        for (const auto& [sc, member] : z.order) total_size += string_size(member) + 8;
    }

    // A stream is its own serialisation behind a u64 length, made here once
    // because its size is only known by making it.
    std::vector<std::string> stream_blobs;
    stream_blobs.reserve(m_streams.size());
    for (const auto& [key, st] : m_streams)
    {
        stream_blobs.emplace_back();
        st.serialize(stream_blobs.back());
        total_size += entry_overhead(key) + 8 + stream_blobs.back().size();
    }
    // The module types the same way, the kind as the blob's first byte.
    std::vector<std::string> ext_blobs;
    ext_blobs.reserve(m_ext.size());
    for (const auto& [key, v] : m_ext)
    {
        ext_blobs.emplace_back(1, static_cast<char>(v.p->kind()));
        // The form Redis's RDB keeps, which for a t-digest is merged.
        v.p->serialize_saved(ext_blobs.back());
        total_size += entry_overhead(key) + 8 + ext_blobs.back().size();
    }
    // A blessed key's mark follows every value, as its key alone.
    for (const auto& key : m_blessed) total_size += 1 + 4 + key.size();
    // So do the members' deadlines, each key's as its count and (member, unix ms) pairs.
    for (const auto& [key, d] : m_mttl)
    {
        if (d.is_template()) continue;
        total_size += 1 + 4 + key.size() + 4;
        d.each([&](std::string_view m, int64_t) { total_size += 4 + m.size() + 8; });
    }

    // Phase 2: mmap temp file and serialize directly into mapped region
    //
    // ─── 0600, AND CREATED THAT WAY ─────────────────────────────────────────
    // 0600 rather than the literal 0644 a dump was written at, created O_EXCL
    // after an unlink because O_CREAT does not touch an existing file's mode
    // and this .tmp name is deterministic -- and cache_instance::start() loads
    // this path, so it is what the cache will hold rather than a report of
    // what it held.
    unlink(tmp_path.c_str());
    int fd_raw = open(tmp_path.c_str(), O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd_raw < 0) return false;

    // Blocks reserved, not a sparse file: a store into a mapping the disk has
    // no room behind raises SIGBUS rather than an error, so a full disk ended
    // the worker in the middle of a stop instead of failing the dump.
    // ftruncate stays the fallback only where fallocate is not supported.
    int rc = ::fallocate(fd_raw, 0, 0, static_cast<off_t>(total_size));
    if (rc != 0 && (errno == EOPNOTSUPP || errno == ENOSYS))
        rc = ftruncate(fd_raw, static_cast<off_t>(total_size));
    if (rc != 0)
    {
        close(fd_raw);
        unlink(tmp_path.c_str());
        return false;
    }

    void* map = mmap(nullptr, total_size, PROT_READ | PROT_WRITE, MAP_SHARED, fd_raw, 0);
    if (map == MAP_FAILED)
    {
        close(fd_raw);
        unlink(tmp_path.c_str());
        return false;
    }

    char* p = static_cast<char*>(map);
    auto now = std::chrono::steady_clock::now();
    const auto wall_now = std::chrono::system_clock::now();

    auto emit = [&](const void* src, size_t n) { std::memcpy(p, src, n); p += n; };
    auto emit_u8  = [&](uint8_t v)  { *p++ = static_cast<char>(v); };
    auto emit_u32 = [&](uint32_t v) { std::memcpy(p, &v, 4); p += 4; };
    auto emit_i64 = [&](int64_t v)  { std::memcpy(p, &v, 8); p += 8; };

    auto emit_string = [&](std::string_view s) {
        emit_u32(static_cast<uint32_t>(s.size()));
        emit(s.data(), s.size());
    };

    auto emit_key = [&](uint8_t type, std::string_view key) {
        emit_u8(type);
        emit_string(key);
    };

    auto emit_expiry = [&](std::string_view key) {
        auto eit = m_expiry.find(key);
        if (eit == m_expiry.end())
        {
            emit_u8(0);
        }
        else
        {
            // A wall-clock deadline, because a remaining time restored a week
            // later grants the whole of it again.
            emit_u8(expiry_absolute);
            const int64_t far = far_unix_ms(eit->second);
            emit_i64(far >= 0 ? far : unix_deadline_ms(eit->second, now, wall_now));
        }
    };

    if (!prefix.empty())
        emit(prefix.data(), prefix.size());
    emit(MAGIC_V2, 4);

    for (const auto& [key, value] : m_data)
    {
        emit_key(TYPE_STRING, key);
        emit_string(value);
        emit_expiry(key);
    }

    for (const auto& [key, deq] : m_lists)
    {
        emit_key(TYPE_LIST, key);
        emit_u32(static_cast<uint32_t>(deq.size()));
        for (const auto& elem : deq) emit_string(elem);
        emit_expiry(key);
    }

    for (const auto& [key, s] : m_sets)
    {
        emit_key(TYPE_SET, key);
        emit_u32(static_cast<uint32_t>(s.size()));
        for (const auto& member : s) emit_string(member);
        emit_expiry(key);
    }

    for (const auto& [key, h] : m_hashes)
    {
        emit_key(TYPE_HASH, key);
        emit_u32(static_cast<uint32_t>(h.size()));
        for (const auto& [field, val] : h)
        {
            emit_string(field);
            emit_string(val);
        }
        emit_expiry(key);
    }

    for (const auto& [key, z] : m_zsets)
    {
        emit_key(TYPE_ZSET, key);
        emit_u32(static_cast<uint32_t>(z.size()));
        for (const auto& [sc, member] : z.order)
        {
            emit_string(member);
            std::memcpy(p, &sc, 8); p += 8;
        }
        emit_expiry(key);
    }

    size_t blob_i = 0;
    for (const auto& [key, st] : m_streams)
    {
        const std::string& blob = stream_blobs[blob_i++];
        emit_key(TYPE_STREAM, key);
        emit_i64(static_cast<int64_t>(blob.size()));
        emit(blob.data(), blob.size());
        emit_expiry(key);
    }
    blob_i = 0;
    for (const auto& [key, v] : m_ext)
    {
        const std::string& blob = ext_blobs[blob_i++];
        emit_key(TYPE_EXT, key);
        emit_i64(static_cast<int64_t>(blob.size()));
        emit(blob.data(), blob.size());
        emit_expiry(key);
    }
    for (const auto& key : m_blessed) emit_key(TYPE_BLESS, key);
    for (const auto& [key, d] : m_mttl)
    {
        if (d.is_template()) continue;
        emit_key(TYPE_MTTL, key);
        emit_u32(static_cast<uint32_t>(d.size()));
        d.each([&](std::string_view m, int64_t at) {
            emit_string(m);
            emit_i64(at);
        });
    }

    // A dump the disk could not take is no dump, and the one before it stays in place.
    const bool synced = msync(map, total_size, MS_SYNC) == 0;
    munmap(map, total_size);
    const bool flushed = synced && fsync(fd_raw) == 0;
    close(fd_raw);
    if (!flushed)
    {
        unlink(tmp_path.c_str());
        return false;
    }

    if (rename(tmp_path.c_str(), std::string(path).c_str()) == 0)
        return true;
    unlink(tmp_path.c_str());
    return false;
}

bool cache_store::load(std::string_view path, size_t offset)
{
    load_functions_beside(path, functions_blob, functions_gen);
    // mmap path: zero-copy read from page cache
    int fd_raw = open(std::string(path).c_str(), O_RDONLY | O_CLOEXEC);
    if (fd_raw < 0)
        return false;

    struct stat st;
    if (fstat(fd_raw, &st) < 0
        || st.st_size < 4
        || static_cast<size_t>(st.st_size) < offset + 4)
    {
        close(fd_raw);
        return false;
    }

    // ─── THE DUMPS THAT ARE ALREADY ON DISK ─────────────────────────────────
    // The same repair state_persistence makes to the runtime records, through
    // fchmod on the descriptor already opened so it cannot be pointed at a
    // different file, narrowing only.
    if ((st.st_mode & 0077) != 0)
    {
        if (fchmod(fd_raw, st.st_mode & 0700) == 0)
            LOG_INFO(("cache: tightened " + std::string(path) +
                      " to 0600 — a persistence dump holds whatever was cached "
                      "and was readable by other users on this machine").c_str());
    }

    auto file_size = static_cast<size_t>(st.st_size);
    void* map = mmap(nullptr, file_size, PROT_READ, MAP_PRIVATE, fd_raw, 0);
    close(fd_raw);

    if (map == MAP_FAILED)
    {
        // Fallback to ifstream
        std::ifstream file(std::string(path), std::ios::binary);
        if (!file) return false;
        if (offset > 0) file.seekg(static_cast<std::streamoff>(offset));
        char header[4]{};
        file.read(header, 4);
        if (!file) return false;
        if (std::memcmp(header, MAGIC_V2, 4) == 0)
            return load_v2_stream(file);
        uint32_t first_key_len;
        std::memcpy(&first_key_len, header, sizeof(first_key_len));
        return load_v1(file, first_key_len);
    }

    // The caller's header, if it wrote one, is skipped here and nowhere else:
    // everything below this line reads exactly the bytes it always read.
    const char* data = static_cast<const char*>(map) + offset;
    file_size -= offset;

    if (std::memcmp(data, MAGIC_V2, 4) == 0)
    {
        bool ok = load_v2(data + 4, file_size - 4);
        munmap(map, file_size + offset);
        return ok;
    }

    // v1 format — fall back to stream parser
    munmap(map, file_size + offset);
    std::ifstream file(std::string(path), std::ios::binary);
    if (!file) return false;
    if (offset > 0) file.seekg(static_cast<std::streamoff>(offset));
    char header[4]{};
    file.read(header, 4);
    if (!file) return false;
    uint32_t first_key_len;
    std::memcpy(&first_key_len, header, sizeof(first_key_len));
    return load_v1(file, first_key_len);
}


// Everything, including the counters.  Extracted from load_v2, which had the
// only copy: a second hand-written clear is a second chance to leave
// m_list_elems standing while the lists it counts are gone, and the memory
// figure would then never come back to zero.
void cache_store::flush_all(bool sync)
{
    encoding_forget_all();
    m_blessed.clear();
    const size_t held = m_data.size() + m_lists.size() + m_sets.size() + m_hashes.size() + m_zsets.size() +
                        m_streams.size() + m_ext.size() + m_list_elems + m_set_elems + m_hash_fields + m_zset_members;
    if (held >= retire_floor)
    {
        // Moved out whole, so the clears below find empty tables and bump their epochs as before.
        struct retired : garbage
        {
            retired(cache_store& s)
                : data(std::move(s.m_data)), lists(std::move(s.m_lists)), sets(std::move(s.m_sets)),
                  hashes(std::move(s.m_hashes)), zsets(std::move(s.m_zsets)), streams(std::move(s.m_streams)),
                  ext(std::move(s.m_ext)),
                  expiry(std::move(s.m_expiry)), lru(std::move(s.m_lru))
            {
            }
            string_map data; list_map lists; set_map sets; hash_map hashes; zset_map zsets; stream_map streams; ext_map ext;
            expiry_map expiry; socketley::util::lru_index<char> lru;
        };
        std::unique_ptr<garbage> r = std::make_unique<retired>(*this);
        // With no thread to be had it is freed here, as every flush was.
        if (sync || !the_reaper().take(r))
            r.reset();
    }
    m_data.clear();
    m_lists.clear();
    m_sets.clear();
    m_hashes.clear();
    m_zsets.clear();
    m_streams.clear();
    m_ext.clear();
    m_far_at.clear();
    m_far_tag.clear();
    m_list_elems   = 0;
    m_set_elems    = 0;
    m_hash_fields  = 0;
    m_zset_members = 0;
    m_expiry.clear();
    m_mttl_due.clear();
    m_mttl.clear();
    m_mttl_live    = 0;
    m_mttl_members = 0;
    m_current_memory = 0;
    m_lru.clear();
}

bool cache_store::load_owned(std::string_view path, size_t offset, uint32_t shard_index, uint32_t shard_count)
{
    load_functions_beside(path, functions_blob, functions_gen);
    const int fd = open(std::string(path).c_str(), O_RDONLY | O_CLOEXEC);
    struct stat st{};
    void* map = MAP_FAILED;
    size_t size = 0;
    if (fd >= 0 && fstat(fd, &st) == 0 && static_cast<size_t>(st.st_size) >= offset + 4)
    {
        size = static_cast<size_t>(st.st_size);
        map  = mmap(nullptr, size, PROT_READ, MAP_PRIVATE, fd, 0);
    }
    if (fd >= 0)
        close(fd);
    if (map != MAP_FAILED)
    {
        const char* data = static_cast<const char*>(map) + offset;
        if (std::memcmp(data, MAGIC_V2, 4) == 0)
        {
            const bool ok = load_v2(data + 4, size - offset - 4, shard_index, shard_count);
            munmap(map, size);
            return ok;
        }
        munmap(map, size);
    }
    cache_store incoming;
    if (!incoming.load(path, offset))
        return false;
    adopt_owned(incoming, shard_index, shard_count);
    return true;
}

bool cache_store::load_v2(const char* data, size_t size, uint32_t owner_index, uint32_t owner_count)
{
    if (owner_count == 0)
        flush_all();

    auto now = std::chrono::steady_clock::now();
    const int64_t wall_now_ms = socketley::wall::now_ms();
    const char* p = data;
    const char* end = data + size;

    auto remaining = [&]() -> size_t { return static_cast<size_t>(end - p); };

    auto read_u8 = [&](uint8_t& v) -> bool {
        if (remaining() < 1) return false;
        v = static_cast<uint8_t>(*p++);
        return true;
    };

    auto read_u32 = [&](uint32_t& v) -> bool {
        if (remaining() < 4) return false;
        std::memcpy(&v, p, 4); p += 4;
        return true;
    };

    auto read_i64 = [&](int64_t& v) -> bool {
        if (remaining() < 8) return false;
        std::memcpy(&v, p, 8); p += 8;
        return true;
    };

    auto read_string = [&](std::string& out) -> bool {
        uint32_t len = 0;
        if (!read_u32(len)) return false;
        if (remaining() < len) return false;
        // Constructed and not assign()ed into, because assign() rounds up to
        // twice the old capacity and a cache reloading its own dump occupied
        // more than the one that wrote it.
        out = std::string(p, len);
        p += len;
        return true;
    };

    // A key another shard owns is read past and kept nowhere, deadline included.
    bool keep = true;

    // False on a short read, and `expired` set for a deadline already past, so
    // every type is dropped alike rather than restored with no deadline at all.
    auto read_expiry = [&](const std::string& key, bool& expired) -> bool {
        uint8_t has = 0;
        if (!read_u8(has)) return false;
        if (has == 0) { expired = !keep; return true; }
        int64_t v = 0;
        if (!read_i64(v)) return false;
        if (!keep) { expired = true; return true; }
        const int64_t left = expiry_left_ms(has, v, wall_now_ms);
        if (left > 0) m_expiry[key] = deadline_loaded(now, left, has == expiry_absolute ? v : -1);
        else          expired = true;
        return true;
    };

    while (p < end)
    {
        uint8_t type = 0;
        if (!read_u8(type)) return false;

        // A dump cut inside a key's header is as short as one cut inside its value, and loads as nothing.
        std::string key;
        if (!read_string(key)) return false;
        keep = owner_count == 0 || cache_shard_of(key, owner_count) == owner_index;

        bool expired = false;

        switch (type)
        {
            case TYPE_STRING:
            {
                std::string value;
                if (!read_string(value)) return false;
                if (!read_expiry(key, expired)) return false;
                if (!expired)
                    adopt_loaded_string(std::move(key), std::move(value));
                break;
            }
            case TYPE_LIST:
            {
                uint32_t count = 0;
                if (!read_u32(count)) return false;
                list_inner deq;
                for (uint32_t i = 0; i < count; i++)
                {
                    std::string elem;
                    if (!read_string(elem)) return false;
                    deq.push_back(std::move(elem));
                }
                if (!read_expiry(key, expired)) return false;
                if (!expired)
                    adopt_loaded_list(std::move(key), std::move(deq));
                break;
            }
            case TYPE_SET:
            {
                uint32_t count = 0;
                if (!read_u32(count)) return false;
                set_inner s;
                for (uint32_t i = 0; i < count; i++)
                {
                    std::string member;
                    if (!read_string(member)) return false;
                    s.insert(std::move(member));
                }
                if (!read_expiry(key, expired)) return false;
                if (!expired)
                    adopt_loaded_set(std::move(key), std::move(s));
                break;
            }
            case TYPE_HASH:
            {
                uint32_t count = 0;
                if (!read_u32(count)) return false;
                hash_inner h;
                for (uint32_t i = 0; i < count; i++)
                {
                    std::string field, val;
                    if (!read_string(field)) return false;
                    if (!read_string(val)) return false;
                    h.set(field, val);
                }
                if (!read_expiry(key, expired)) return false;
                if (!expired)
                    adopt_loaded_hash(std::move(key), std::move(h));
                break;
            }
            case TYPE_ZSET:
            {
                uint32_t count = 0;
                if (!read_u32(count)) return false;
                zset_inner z;
                for (uint32_t i = 0; i < count; i++)
                {
                    std::string member;
                    double      sc = 0.0;
                    if (!read_string(member)) return false;
                    if (remaining() < 8) return false;
                    std::memcpy(&sc, p, 8); p += 8;
                    z.add(sc, member);
                }
                if (!read_expiry(key, expired)) return false;
                if (!expired)
                    adopt_loaded_zset(std::move(key), std::move(z));
                break;
            }
            case TYPE_STREAM:
            {
                int64_t len = 0;
                if (!read_i64(len) || len < 0 || remaining() < static_cast<size_t>(len)) return false;
                stream_inner st;
                if (!st.deserialize(std::string_view(p, static_cast<size_t>(len)))) return false;
                p += len;
                if (!read_expiry(key, expired)) return false;
                if (!expired)
                    adopt_loaded_stream(std::move(key), std::move(st));
                break;
            }
            case TYPE_EXT:
            {
                int64_t len = 0;
                if (!read_i64(len) || len < 1 || remaining() < static_cast<size_t>(len)) return false;
                auto v = ext_deserialize(static_cast<ext_kind>(*p), std::string_view(p + 1, static_cast<size_t>(len) - 1));
                if (!v) return false;
                p += len;
                if (!read_expiry(key, expired)) return false;
                if (!expired)
                    adopt_loaded_ext(std::move(key), ext_value(std::move(v)));
                break;
            }
            case TYPE_BLESS:
                if (keep && this->type(key) != "none") bless(key, true);
                break;
            case TYPE_MTTL:
            {
                uint32_t count = 0;
                if (!read_u32(count)) return false;
                std::vector<std::pair<std::string, int64_t>> due;
                for (uint32_t i = 0; i < count; i++)
                {
                    std::string member;
                    int64_t at = 0;
                    if (!read_string(member) || !read_i64(at)) return false;
                    due.emplace_back(std::move(member), at);
                }
                if (keep)
                    adopt_loaded_member_ttls(key, due, wall_now_ms);
                break;
            }
            default:
                return false;
        }
    }

    return true;
}

// Where the file ends, so a length read from it can be checked before a string is sized to it.
static std::streamoff stream_end(std::ifstream& file)
{
    const std::streampos cur = file.tellg();
    file.seekg(0, std::ios::end);
    const std::streampos end = file.tellg();
    file.seekg(cur);
    return end;
}

static bool stream_fits(std::ifstream& file, std::streamoff file_end, uint64_t n)
{
    const std::streamoff cur = file.tellg();
    return cur >= 0 && file_end >= cur && n <= static_cast<uint64_t>(file_end - cur);
}

bool cache_store::load_v2_stream(std::ifstream& file)
{
    // Legacy ifstream-based parser (fallback when mmap fails)
    flush_all();

    const std::streamoff file_end = stream_end(file);

    auto now = std::chrono::steady_clock::now();
    const int64_t wall_now_ms = socketley::wall::now_ms();

    auto read_string = [&](std::string& out) -> bool {
        uint32_t len = 0;
        file.read(reinterpret_cast<char*>(&len), sizeof(len));
        if (!file) return false;
        if (!stream_fits(file, file_end, len)) return false;
        // Sized on construction rather than resize()d into, for the reason
        // given in load_v2(): growing a fresh string to 16..29 bytes buys 30.
        std::string buf(len, '\0');
        file.read(buf.data(), len);
        out = std::move(buf);
        return file.good() || file.eof();
    };

    // The same rule as load_v2's, over a stream.
    auto read_expiry = [&](const std::string& key, bool& expired) -> bool {
        uint8_t has = 0;
        file.read(reinterpret_cast<char*>(&has), 1);
        if (!file) return false;
        if (has == 0) return true;
        int64_t v = 0;
        file.read(reinterpret_cast<char*>(&v), sizeof(v));
        if (!file) return false;
        const int64_t left = expiry_left_ms(has, v, wall_now_ms);
        if (left > 0) m_expiry[key] = deadline_loaded(now, left, has == expiry_absolute ? v : -1);
        else          expired = true;
        return true;
    };

    while (file)
    {
        uint8_t type = 0;
        file.read(reinterpret_cast<char*>(&type), 1);
        if (!file) break;

        // Cut inside a key's header is a cut dump, as load_v2 says.
        std::string key;
        if (!read_string(key)) return false;

        bool expired = false;

        switch (type)
        {
            case TYPE_STRING:
            {
                std::string value;
                if (!read_string(value)) return false;
                if (!read_expiry(key, expired)) return false;
                if (!expired)
                    adopt_loaded_string(std::move(key), std::move(value));
                break;
            }
            case TYPE_LIST:
            {
                uint32_t count = 0;
                file.read(reinterpret_cast<char*>(&count), sizeof(count));
                if (!file) return false;
                list_inner deq;
                for (uint32_t i = 0; i < count; i++)
                {
                    std::string elem;
                    if (!read_string(elem)) return false;
                    deq.push_back(std::move(elem));
                }
                if (!read_expiry(key, expired)) return false;
                if (!expired)
                    adopt_loaded_list(std::move(key), std::move(deq));
                break;
            }
            case TYPE_SET:
            {
                uint32_t count = 0;
                file.read(reinterpret_cast<char*>(&count), sizeof(count));
                if (!file) return false;
                set_inner s;
                for (uint32_t i = 0; i < count; i++)
                {
                    std::string member;
                    if (!read_string(member)) return false;
                    s.insert(std::move(member));
                }
                if (!read_expiry(key, expired)) return false;
                if (!expired)
                    adopt_loaded_set(std::move(key), std::move(s));
                break;
            }
            case TYPE_HASH:
            {
                uint32_t count = 0;
                file.read(reinterpret_cast<char*>(&count), sizeof(count));
                if (!file) return false;
                hash_inner h;
                for (uint32_t i = 0; i < count; i++)
                {
                    std::string field, val;
                    if (!read_string(field)) return false;
                    if (!read_string(val)) return false;
                    h.set(field, val);
                }
                if (!read_expiry(key, expired)) return false;
                if (!expired)
                    adopt_loaded_hash(std::move(key), std::move(h));
                break;
            }
            case TYPE_ZSET:
            {
                uint32_t count = 0;
                file.read(reinterpret_cast<char*>(&count), sizeof(count));
                if (!file) return false;
                zset_inner z;
                for (uint32_t i = 0; i < count; i++)
                {
                    std::string member;
                    double      sc = 0.0;
                    if (!read_string(member)) return false;
                    file.read(reinterpret_cast<char*>(&sc), sizeof(sc));
                    if (!file) return false;
                    z.add(sc, member);
                }
                if (!read_expiry(key, expired)) return false;
                if (!expired)
                    adopt_loaded_zset(std::move(key), std::move(z));
                break;
            }
            case TYPE_STREAM:
            {
                int64_t len = 0;
                file.read(reinterpret_cast<char*>(&len), sizeof(len));
                if (!file || len < 0 || !stream_fits(file, file_end, static_cast<uint64_t>(len))) return false;
                std::string blob(static_cast<size_t>(len), '\0');
                file.read(blob.data(), len);
                if (!file) return false;
                stream_inner st;
                if (!st.deserialize(blob)) return false;
                if (!read_expiry(key, expired)) return false;
                if (!expired)
                    adopt_loaded_stream(std::move(key), std::move(st));
                break;
            }
            case TYPE_EXT:
            {
                int64_t len = 0;
                file.read(reinterpret_cast<char*>(&len), sizeof(len));
                if (!file || len < 1 || !stream_fits(file, file_end, static_cast<uint64_t>(len))) return false;
                std::string blob(static_cast<size_t>(len), '\0');
                file.read(blob.data(), len);
                if (!file) return false;
                auto v = ext_deserialize(static_cast<ext_kind>(blob[0]), std::string_view(blob).substr(1));
                if (!v) return false;
                if (!read_expiry(key, expired)) return false;
                if (!expired)
                    adopt_loaded_ext(std::move(key), ext_value(std::move(v)));
                break;
            }
            case TYPE_BLESS:
                if (this->type(key) != "none") bless(key, true);
                break;
            case TYPE_MTTL:
            {
                uint32_t count = 0;
                file.read(reinterpret_cast<char*>(&count), sizeof(count));
                if (!file) return false;
                std::vector<std::pair<std::string, int64_t>> due;
                for (uint32_t i = 0; i < count; i++)
                {
                    std::string member;
                    int64_t at = 0;
                    if (!read_string(member)) return false;
                    file.read(reinterpret_cast<char*>(&at), sizeof(at));
                    if (!file) return false;
                    due.emplace_back(std::move(member), at);
                }
                adopt_loaded_member_ttls(key, due, wall_now_ms);
                break;
            }
            default:
                return false;
        }
    }

    return true;
}

bool cache_store::load_v1(std::ifstream& file, uint32_t first_key_len)
{
    flush_all();

    const std::streamoff file_end = stream_end(file);

    // Process the first entry (key_len already read)
    uint32_t key_len = first_key_len;

    while (true)
    {
        // Short anywhere inside an entry is a cut dump; only the end of the file between entries is its end.
        if (!stream_fits(file, file_end, key_len)) return false;
        std::string key(key_len, '\0');
        file.read(key.data(), key_len);
        if (!file) return false;

        uint32_t val_len = 0;
        file.read(reinterpret_cast<char*>(&val_len), sizeof(val_len));
        if (!file) return false;

        if (!stream_fits(file, file_end, val_len)) return false;
        std::string value(val_len, '\0');
        file.read(value.data(), val_len);
        if (!file) return false;

        adopt_loaded_string(std::move(key), std::move(value));

        // Try reading next key_len
        file.read(reinterpret_cast<char*>(&key_len), sizeof(key_len));
        if (!file)
            return file.gcount() == 0;
    }
}

// ─── Eviction / Memory ───

void cache_store::set_max_memory(size_t bytes)
{
    // touch_lru is a no-op while there is no limit, so switching one on over
    // existing data would otherwise leave try_evict an empty list.
    const bool enabling = (m_max_memory == 0 && bytes != 0);
    m_max_memory = bytes;
    if (enabling)
        rebuild_lru();
}

void cache_store::set_eviction(eviction_policy policy)
{
    m_eviction = policy;
}

// Each of these measures the entry after it has been moved into place, for the
// same reason the live writes do: what a restored string costs is whatever
// buffer it arrived with, not the sum of the lengths that were on disk.
void cache_store::adopt_loaded_string(std::string&& key, std::string&& value)
{
    auto it = m_data.insert_or_assign(std::move(key), std::move(value)).first;
    track_add(entry_cost(it->first, it->second));
    touch_lru(it->first);
}

void cache_store::adopt_loaded_list(std::string&& key, list_inner&& deq)
{
    m_list_elems += deq.size();
    auto it = m_lists.insert_or_assign(std::move(key), std::move(deq)).first;
    track_add(entry_cost(it->first, it->second));
    touch_lru(it->first);
}

void cache_store::adopt_loaded_set(std::string&& key, set_inner&& members)
{
    m_set_elems += members.size();
    auto it = m_sets.insert_or_assign(std::move(key), std::move(members)).first;
    track_add(entry_cost(it->first, it->second));
    touch_lru(it->first);
}

void cache_store::adopt_loaded_hash(std::string&& key, hash_inner&& fields)
{
    m_hash_fields += fields.size();
    auto it = m_hashes.insert_or_assign(std::move(key), std::move(fields)).first;
    track_add(entry_cost(it->first, it->second));
    touch_lru(it->first);
}

void cache_store::adopt_loaded_zset(std::string&& key, zset_inner&& members)
{
    m_zset_members += members.size();
    auto it = m_zsets.insert_or_assign(std::move(key), std::move(members)).first;
    track_add(entry_cost(it->first, it->second));
    touch_lru(it->first);
}

void cache_store::adopt_loaded_ext(std::string&& key, ext_value&& v)
{
    auto it = m_ext.insert_or_assign(std::move(key), std::move(v)).first;
    track_add(entry_cost(it->first, it->second));
    touch_lru(it->first);
}

void cache_store::adopt_loaded_stream(std::string&& key, stream_inner&& s)
{
    auto it = m_streams.insert_or_assign(std::move(key), std::move(s)).first;
    track_add(entry_cost(it->first, it->second));
    touch_lru(it->first);
}

// A key's member deadlines as a dump holds them: the members already past theirs are not restored, the key with
// them once none is left, as Redis's load skips them.
void cache_store::adopt_loaded_member_ttls(const std::string& key,
                                           const std::vector<std::pair<std::string, int64_t>>& due, int64_t now)
{
    const bool hash = m_hashes.find(key) != m_hashes.end();
    if (!hash && m_sets.find(key) == m_sets.end())
        return;
    mark_member_ttl_capable(key);
    for (const auto& [m, at] : due)
    {
        if (at < now)
        {
            if (hash) hdel(key, m);
            else srem(key, m);
        }
        else if (hash ? hexists(key, m) : sismember(key, m))
            set_member_ttl(key, m, at);
    }
}

void cache_store::rebuild_lru()
{
    for (const auto& e : m_data)   touch_lru(e.first);
    for (const auto& e : m_lists)  touch_lru(e.first);
    for (const auto& e : m_sets)   touch_lru(e.first);
    for (const auto& e : m_hashes) touch_lru(e.first);
    // The same omission as the expiry chain: without this a maxmemory set
    // after the fact could never evict a sorted set, because nothing had put
    // one in the LRU.
    for (const auto& e : m_zsets)  touch_lru(e.first);
    for (const auto& e : m_streams) touch_lru(e.first);
    for (const auto& e : m_ext) touch_lru(e.first);
}

void cache_store::drop_lru(std::string_view key)
{
    if (__builtin_expect(!m_blessed.empty(), 0)) bless(key, false);
    if (!m_lru.erase(key))
        return;
    // The copy of the key goes with it, counted here because entering and
    // leaving the LRU is the only thing that creates or destroys it.
    track_sub(lru_key_copies(key.size()));
}

void cache_store::touch_lru_ordered(std::string_view key)
{
    // A hit relinks the node with no allocation; only a key new to the order
    // is copied, and that copy is counted.
    if (m_lru.touch(key))
        return;
    m_lru.use(std::string(key));
    track_add(lru_key_copies(key.size()));
}

bool cache_store::try_evict(size_t needed, const std::string_view* protect)
{
    if (m_eviction == evict_none)
        return false;

    // Same measure check_memory uses — evicting against payload alone would
    // stop far short of the limit the caller actually set.
    while (get_memory_used() + needed > m_max_memory && !m_lru.empty())
    {
        // The key the caller is writing is not a candidate, so when it is the
        // only thing left the write is refused rather than paid for with its
        // own data.
        const bool protect_resident = (protect != nullptr && m_lru.contains(*protect));
        const bool pinned_resident  = (m_pinned != nullptr && m_lru.contains(*m_pinned)
                                       && !(protect_resident && *m_pinned == *protect));
        // A blessed key is no candidate either, counted once where it is also the protected or pinned one.
        size_t holy = m_blessed.size();
        if (holy != 0)
        {
            if (protect_resident && blessed(*protect)) --holy;
            if (pinned_resident && blessed(*m_pinned) && !(protect_resident && *m_pinned == *protect)) --holy;
        }
        const size_t held_n = (protect_resident ? 1 : 0) + (pinned_resident ? 1 : 0) + holy;
        const size_t candidates = m_lru.size() > held_n ? m_lru.size() - held_n : 0;
        if (candidates == 0)
            break;

        auto is_held = [&](std::string_view k) {
            return (protect_resident && k == *protect) || (pinned_resident && k == *m_pinned) || blessed(k);
        };

        size_t skip = 0;
        std::string victim;
        bool found = false;
        if (m_eviction >= evict_volatile_lru)
        {
            if (m_eviction == evict_volatile_lru)
                m_lru.each_cold_first([&](const std::string& k, char&) {
                    if (is_held(k) || m_expiry.find(k) == m_expiry.end())
                        return true;
                    victim = k;
                    found  = true;
                    return false;
                });
            else
            {
                // Sixteen samples, as Redis's eviction pool takes: the first for random, the nearest deadline for ttl.
                static thread_local std::mt19937_64 vrng(std::random_device{}());
                std::chrono::steady_clock::time_point best{};
                for (int t = 0; t < 16; ++t)
                {
                    const auto e = m_expiry.at_random([&] { return vrng(); });
                    if (e == m_expiry.end() || is_held(e->first))
                        continue;
                    if (!found || e->second < best)
                    {
                        victim = std::string(e->first);
                        best   = e->second;
                        found  = true;
                    }
                    if (m_eviction == evict_volatile_random)
                        break;
                }
                for (auto e = m_expiry.begin(); !found && e != m_expiry.end(); ++e)
                    if (!is_held(e->first))
                    {
                        victim = std::string(e->first);
                        found  = true;
                    }
            }
            // No key with a deadline is left to take, so the write is refused, as Redis refuses it.
            if (!found)
                break;
        }
        else if (m_eviction != evict_allkeys_lru)   // evict_allkeys_random
        {
            static thread_local std::mt19937 rng(std::random_device{}());

            // A random bucket, then a random key in its chain, as Redis samples, since walking the order to a random index costs half the keyspace per victim.
            const size_t buckets = m_lru.bucket_count();
            for (int tries = 0; tries < 64 && !found; ++tries)
            {
                const size_t b   = std::uniform_int_distribution<size_t>(0, buckets - 1)(rng);
                const size_t len = m_lru.bucket_size(b);
                if (len == 0)
                    continue;
                const size_t pick = std::uniform_int_distribution<size_t>(0, len - 1)(rng);
                size_t at = 0;
                m_lru.each_in_bucket(b, [&](const std::string& k, char&) {
                    if (at++ == pick && !is_held(k))
                    {
                        victim = k;
                        found  = true;
                    }
                });
            }

            // A table emptied far below its bucket count rarely lands a sample, and the walk below is short there.
            if (!found)
                skip = std::uniform_int_distribution<size_t>(0, candidates - 1)(rng);
        }

        // The LRU policy takes the coldest key and the random one the skip'th
        // candidate from there, both stepping over the protected keys.
        if (!found)
            m_lru.each_cold_first([&](const std::string& k, char&) {
                if (is_held(k))
                    return true;
                if (skip == 0)
                {
                    victim = k;
                    found  = true;
                    return false;
                }
                --skip;
                return true;
            });
        if (!found)
            break;

        // drop_lru() is the one place that knows what leaving the LRU costs,
        // so an eviction path that skipped it would leak those bytes into the
        // reported figure.
        note_lazy(victim, m_lazy.eviction);
        drop_lru(victim);
        m_expiry.erase(victim);
        ++m_evicted;
        if (__builtin_expect(m_evict_log != nullptr, 0) && m_evict_log->size() < evict_log_max)
            m_evict_log->push_back(victim);

        if (__builtin_expect(!m_mttl.empty(), 0))
            drop_member_ttls(victim);
        // Delete from whichever container holds it
        if (auto it = m_data.find(victim); it != m_data.end())
        {
            track_sub(entry_cost(it->first, it->second));
            encoding_forget(it->first); m_data.erase(it);
        }
        else if (auto it = m_lists.find(victim); it != m_lists.end())
        {
            track_sub(entry_cost(it->first, it->second));
            m_list_elems -= it->second.size();
            encoding_forget(it->first); m_lists.erase(it);
        }
        else if (auto it = m_sets.find(victim); it != m_sets.end())
        {
            track_sub(entry_cost(it->first, it->second));
            m_set_elems -= it->second.size();
            encoding_forget(it->first); m_sets.erase(it);
        }
        else if (auto it = m_hashes.find(victim); it != m_hashes.end())
        {
            track_sub(entry_cost(it->first, it->second));
            m_hash_fields -= it->second.size();
            encoding_forget(it->first); m_hashes.erase(it);
        }
        else if (auto it = m_zsets.find(victim); it != m_zsets.end())
        {
            track_sub(entry_cost(it->first, it->second));
            m_zset_members -= it->second.size();
            m_zsets.erase(it);
        }
        else if (auto it = m_streams.find(victim); it != m_streams.end())
        {
            track_sub(entry_cost(it->first, it->second));
            m_streams.erase(it);
        }
        else if (auto it = m_ext.find(victim); it != m_ext.end())
        {
            track_sub(entry_cost(it->first, it->second));
            m_ext.erase(it);
        }
    }

    // What blessed keys hold may take the store a quarter past its limit before a write is refused, as Redis allows.
    const size_t want = get_memory_used() + needed;
    return want <= m_max_memory || (!m_blessed.empty() && want <= m_max_memory + m_max_memory / 4);
}

// ─── Pub/Sub ───

bool cache_store::subscribe(int fd, std::string_view channel)
{
    const auto [it, fresh] = m_channels.try_emplace(std::string(channel));
    const bool added = it->second.insert(fd).second;
    if (added)
        m_fd_channels[fd].emplace(channel);
    if (fresh && m_chan_observer)
        m_chan_observer(m_chan_observer_ctx, it->first, true);
    return added;
}

bool cache_store::unsubscribe(int fd, std::string_view channel)
{
    auto it = m_channels.find(channel);
    if (it == m_channels.end())
        return false;
    const bool removed = it->second.erase(fd) > 0;
    if (removed)
        forget(m_fd_channels, fd, channel);
    if (it->second.empty())
    {
        if (m_chan_observer)
            m_chan_observer(m_chan_observer_ctx, it->first, false);
        m_channels.erase(it);
    }
    return removed;
}

// A pattern has no bit to look up, so these are walked and matched on every
// publish -- which is why they are a separate map: the exact channels stay a
// hash lookup and pay nothing for a feature they are not using.
bool cache_store::psubscribe(int fd, std::string_view pattern)
{
    const bool added = m_patterns[std::string(pattern)].insert(fd).second;
    if (added)
        m_fd_patterns[fd].emplace(pattern);
    return added;
}

bool cache_store::punsubscribe(int fd, std::string_view pattern)
{
    auto it = m_patterns.find(pattern);
    if (it == m_patterns.end()) return false;
    const bool removed = it->second.erase(fd) > 0;
    if (removed)
        forget(m_fd_patterns, fd, pattern);
    if (it->second.empty()) m_patterns.erase(it);
    return removed;
}

void cache_store::forget(std::unordered_map<int, name_set>& by_fd, int fd, std::string_view name)
{
    const auto it = by_fd.find(fd);
    if (it == by_fd.end())
        return;
    if (const auto n = it->second.find(name); n != it->second.end())
        it->second.erase(n);
    if (it->second.empty())
        by_fd.erase(it);
}

std::vector<std::string> cache_store::subscriptions_of(int fd, bool patterns) const
{
    std::vector<std::string> out;
    const auto& by_fd = patterns ? m_fd_patterns : m_fd_channels;
    if (const auto it = by_fd.find(fd); it != by_fd.end())
        out.assign(it->second.begin(), it->second.end());
    return out;
}

void cache_store::punsubscribe_all(int fd)
{
    const auto mine = m_fd_patterns.find(fd);
    if (mine == m_fd_patterns.end())
        return;
    for (const std::string& name : mine->second)
        if (auto it = m_patterns.find(name); it != m_patterns.end())
        {
            it->second.erase(fd);
            if (it->second.empty())
                m_patterns.erase(it);
        }
    m_fd_patterns.erase(mine);
}

bool cache_store::ssubscribe(int fd, std::string_view channel)
{
    const bool added = m_schannels[std::string(channel)].insert(fd).second;
    if (added)
        m_fd_schannels[fd].emplace(channel);
    return added;
}

bool cache_store::sunsubscribe(int fd, std::string_view channel)
{
    auto it = m_schannels.find(channel);
    if (it == m_schannels.end()) return false;
    const bool removed = it->second.erase(fd) > 0;
    if (removed)
        forget(m_fd_schannels, fd, channel);
    if (it->second.empty()) m_schannels.erase(it);
    return removed;
}

std::vector<std::string> cache_store::ssubscriptions_of(int fd) const
{
    std::vector<std::string> out;
    if (const auto it = m_fd_schannels.find(fd); it != m_fd_schannels.end())
        out.assign(it->second.begin(), it->second.end());
    return out;
}

size_t cache_store::ssubscription_count(int fd) const
{
    const auto it = m_fd_schannels.find(fd);
    return it == m_fd_schannels.end() ? 0 : it->second.size();
}

const std::unordered_set<int>* cache_store::get_ssubscribers(std::string_view channel) const
{
    auto it = m_schannels.find(channel);
    return it == m_schannels.end() ? nullptr : &it->second;
}

void cache_store::unsubscribe_all(int fd)
{
    // The shard channels go with the channels: every caller is a connection leaving pub/sub altogether.
    if (const auto sh = m_fd_schannels.find(fd); sh != m_fd_schannels.end())
    {
        for (const std::string& name : sh->second)
            if (auto it = m_schannels.find(name); it != m_schannels.end())
            {
                it->second.erase(fd);
                if (it->second.empty()) m_schannels.erase(it);
            }
        m_fd_schannels.erase(sh);
    }
    const auto mine = m_fd_channels.find(fd);
    if (mine == m_fd_channels.end())
        return;
    for (const std::string& name : mine->second)
        if (auto it = m_channels.find(name); it != m_channels.end())
        {
            it->second.erase(fd);
            if (it->second.empty())
            {
                if (m_chan_observer)
                    m_chan_observer(m_chan_observer_ctx, it->first, false);
                m_channels.erase(it);
            }
        }
    m_fd_channels.erase(mine);
}

const std::unordered_set<int>* cache_store::get_subscribers(std::string_view channel) const
{
    auto it = m_channels.find(channel);
    if (it == m_channels.end())
        return nullptr;
    return &it->second;
}
