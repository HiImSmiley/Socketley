#pragma once
#include <charconv>
#include <optional>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <set>
#include <deque>
#include <list>
#include <vector>
#include <cstdint>
#include <functional>
#include <chrono>
#include "field_map.h"
#include "list_items.h"
#include "key_table.h"
#include "zskiplist.h"
#include "stream_log.h"
#include "member_ttl.h"
#include "cache_ext.h"
#include "../../shared/util/heap_cost.h"

#include "../../shared/util/lru_index.h"
#include "../../shared/util/transparent_string.h"
#include "../../shared/util/test_access.h"

using string_map = key_table<std::string>;
using list_inner = list_items;
using list_map = key_table<list_inner>;
using set_inner = key_set;
using set_map = key_table<set_inner>;
using hash_inner = field_map;
using hash_map = key_table<hash_inner>;

// A sorted set is two views of one thing: members in score order, and scores
// by member.  The ordered half is a B+tree counted by subtree, because the
// std::set it used to be had the right order and no way to ask WHERE a member
// sits -- see zskiplist.h for what settled it.  The by-member half exists
// only once the set has outgrown its packed form: below that a member's score
// is found by walking at most SMALL_MAX entries, and the index cost more than
// the members it indexed.
class zset_inner
{
public:
    zskiplist order;   // read through here, changed only through the calls below

    size_t size()  const { return order.size(); }
    bool   empty() const { return order.empty(); }

    // The set answers it: a walk while small, its member index once big.
    bool score_of(std::string_view member, double& out) const { return order.score_of(member, out); }

    // A member that is not in the set yet.
    void add(double score, std::string_view member) { order.emplace(packed_score(score), member); }

    // A member that is, moved from `old` to `score`.
    void rescore(std::string_view member, double old, double score) { order.rescore(old, member, packed_score(score)); }

    // The packed form keeps an integral score as an integer, as Redis's listpack does, so -0 is 0 there.
    double packed_score(double score) const { return score == 0 && !order.big() ? 0.0 : score; }

    void remove(std::string_view member, double old) { order.erase(old, member); }

    // What ZSCAN walks, as (member, score): the small form as one bucket,
    // answered in one page as Redis answers a listpack, or the member index's
    // slots, one member or none each.
    class const_local_iterator
    {
        zskiplist::const_iterator m_ord;
        const zskiplist*          m_z{nullptr};
        size_t                    m_b{0};
        bool                      m_small{true};
        bool                      m_done{true};

    public:
        explicit const_local_iterator(zskiplist::const_iterator o) : m_ord(o) {}
        const_local_iterator(const zskiplist* z, size_t b, bool done)
            : m_z(z), m_b(b), m_small(false), m_done(done) {}
        std::pair<std::string_view, double> operator*() const
        {
            if (m_small) return { m_ord->second, m_ord->first };
            zskiplist::entry e;
            m_z->index_entry(m_b, e);
            return { e.second, e.first };
        }
        const_local_iterator& operator++()
        {
            if (m_small) ++m_ord; else m_done = true;
            return *this;
        }
        friend bool operator==(const const_local_iterator& a, const const_local_iterator& b)
        {
            return a.m_small ? a.m_ord == b.m_ord : a.m_done == b.m_done;
        }
        friend bool operator!=(const const_local_iterator& a, const const_local_iterator& b) { return !(a == b); }
    };
    size_t bucket_count() const { return order.big() ? order.index_buckets() : 1; }
    const_local_iterator begin(size_t b) const
    {
        if (!order.big()) return const_local_iterator(order.begin());
        zskiplist::entry e;
        return const_local_iterator(&order, b, !order.index_entry(b, e));
    }
    const_local_iterator end(size_t b) const
    {
        return order.big() ? const_local_iterator(&order, b, true) : const_local_iterator(order.end());
    }
    // A cursor from the small form is never read against the index.
    uint32_t scan_epoch() const { return order.big() ? order.index_epoch() + 1 : 0; }
};
static_assert(sizeof(zset_inner) == 24);
using zset_map = key_table<zset_inner>;
using stream_inner = stream_log;
using stream_map = key_table<stream_inner>;
using ext_map = key_table<ext_value>;
using expiry_map = key_table<std::chrono::steady_clock::time_point>;
using mttl_map = key_table<member_deadlines>;
using channel_map = std::unordered_map<std::string, std::unordered_set<int>, string_hash, string_equal>;

enum eviction_policy : uint8_t
{
    evict_none           = 0,
    evict_allkeys_lru    = 1,
    evict_allkeys_random = 2,
    // Only keys with a deadline are taken, as Redis's volatile-* policies take them.
    evict_volatile_lru    = 3,
    evict_volatile_random = 4,
    evict_volatile_ttl    = 5
};

// INCRBYFLOAT's text, stored and answered alike: the shortest digits that read
// back as the same double, never in exponent form, as Redis writes it -- where
// %.17g stored 0.1 as 0.10000000000000001 and 1e20 as 1e+20.
inline std::string cache_float_text(double v)
{
    char buf[400];
    const auto r = std::to_chars(buf, buf + sizeof(buf), v, std::chars_format::fixed);
    if (r.ec != std::errc{})
        return {};
    return std::string(buf, r.ptr);
}

class cache_store
{
    friend struct test_access<cache_store>;
public:
    cache_store()
    {
        // Sized for a first load, so a small cache never rebuilds its table.
        m_data.reserve(1024);
    }

    // --- Strings (existing) ---
    // Fetching a string key's slot and entry ahead of the command that will
    // look it up, worth its hashing only once the table is past the caches.
    bool keyspace_outgrows_cache() const { return m_data.bucket_count() >= (64u << 10); }
    static uint64_t key_hash(std::string_view key) { return string_map::hash_for_prefetch(key); }
    void prefetch_slot(uint64_t h) const  { m_data.prefetch_slot(h); }
    void prefetch_entry(uint64_t h) const { m_data.prefetch_entry(h); }

    // Every `step`th of n keys, slots then entries, ahead of a command that
    // looks them all up in turn -- one wait for the lot instead of one each.
    // At most PREFETCH_BATCH keys, which is what a caller walks between calls.
    static constexpr size_t PREFETCH_BATCH = 32;
    void prefetch_keys(const std::string_view* keys, size_t n, size_t step) const
    {
        if (!keyspace_outgrows_cache())
            return;
        uint64_t h[PREFETCH_BATCH];
        size_t   m = 0;
        for (size_t i = 0; i < n && m < PREFETCH_BATCH; i += step)
        {
            h[m] = key_hash(keys[i]);
            m_data.prefetch_slot(h[m]);
            // Eight keys behind, the slot has had time to arrive.
            if (m >= 8) m_data.prefetch_entry(h[m - 8]);
            ++m;
        }
        for (size_t j = m > 8 ? m - 8 : 0; j < m; ++j)
            m_data.prefetch_entry(h[j]);
    }

    bool set(std::string_view key, std::string_view value);
    bool get(std::string_view key, std::string& out) const;
    const std::string* get_ptr(std::string_view key) const;

    // Combined check_expiry and get_ptr in a single probe sequence, which
    // avoids two lookups on the hot GET path.
    const std::string* check_expiry_and_get_ptr(std::string_view key);
    // The same read and a plain SET's write with key_hash(key) already taken, so a look-ahead's hash is not taken twice.
    const std::string* get_ptr_hashed(std::string_view key, uint64_t h);
    bool set_hashed(std::string_view key, uint64_t h, std::string_view value);

    // --- Lists ---
    bool lpush(std::string_view key, std::string_view val);
    bool rpush(std::string_view key, std::string_view val);
    // The same, answering the list's length after the push, or 0 where it was refused, which saves LPUSH's reply a lookup.
    size_t push_len(std::string_view key, std::string_view val, bool front) { return push(key, val, front); }
    bool lpop(std::string_view key, std::string& out);
    bool rpop(std::string_view key, std::string& out);
    // The end element handed to `take` as a view before it is removed, so a
    // reply is written from the list itself rather than from a copy of it.
    template <class F>
    bool pop_with(std::string_view key, bool from_head, F&& take)
    {
        auto it = m_lists.find(key);
        if (it == m_lists.end() || it->second.empty())
            return false;
        const std::string_view v = from_head ? it->second.front() : it->second.back();
        take(v);
        const size_t cost  = stored_string(v.size());
        const size_t shape = shape_cost(it->second);
        if (from_head) it->second.pop_front(); else it->second.pop_back();
        after_pop(it, key, cost, shape);
        return true;
    }
    int llen(std::string_view key) const;
    const list_inner* list_ptr(std::string_view key) const;
    std::optional<std::string_view> lindex(std::string_view key, int idx) const;

    // --- Sets ---
    // Returns: 1 = added, 0 = already exists, -1 = type conflict
    int sadd(std::string_view key, std::string_view member);
    bool srem(std::string_view key, std::string_view member);
    bool sismember(std::string_view key, std::string_view member) const;
    int scard(std::string_view key) const;
    const set_inner* set_ptr(std::string_view key) const;

    // ─── Set algebra ────────────────────────────────────────────────────────
    //
    // The result is materialised as owned strings and not as views into the
    // sets, because the STORE forms write their answer back and the
    // destination is allowed to BE one of the sources: SINTERSTORE s s t is
    // legal, and a view into `s` would dangle the moment `s` is replaced.
    //
    // -1 back means a key held something that is not a set; the caller turns
    // that into WRONGTYPE, which is what a client switches on.
    int sinter(const std::string_view* keys, size_t n, std::vector<std::string>& out) const;
    int sunion(const std::string_view* keys, size_t n, std::vector<std::string>& out) const;
    int sdiff (const std::string_view* keys, size_t n, std::vector<std::string>& out) const;

    // Replaces dest outright, as Redis does: an empty result DELETES it rather
    // than leaving an empty set behind, because an empty set is not a thing
    // Redis keeps and EXISTS would disagree with the store otherwise.
    // sreplace_refused, with dest untouched, when the result has no room.
    static constexpr size_t sreplace_refused = static_cast<size_t>(-1);
    size_t sreplace(std::string_view dest, std::vector<std::string>&& members);
    // The same for a STORE of the set algebra over `keys`, its members given the deadlines merged_member_ttls() says.
    size_t sreplace_from(char op, std::string_view dest, const std::string_view* keys, size_t n,
                         std::vector<std::string>&& members);

    // 1 moved, 0 not a member, -1 type conflict.
    int smove(std::string_view src, std::string_view dst, std::string_view member);

    // ─── Whole-key operations ───────────────────────────────────────────────
    //
    // A key lives in exactly one of the five containers and may carry an entry
    // in the expiry map, so moving or copying one has to find it first and
    // take its deadline with it -- Redis carries the TTL through RENAME and,
    // for COPY, does not.
    //
    // 1 done, 0 refused because the destination exists (the NX forms), -2 the
    // source is not there, and for COPY -3 refused for want of room, which
    // RENAME never is.
    int rename_key(std::string_view src, std::string_view dst, bool nx);
    int copy_key(std::string_view src, std::string_view dst, bool replace);

    // Any key at all, empty when the store is.  One container is picked and
    // then one entry inside it, which is not uniform across containers -- and
    // neither is Redis, which samples its own table.
    std::string_view random_key() const;

    // The absolute deadline in seconds or milliseconds since the epoch: -1 for
    // a key with no expiry, -2 for a key that is not there, which is TTL's own
    // pair of answers and what a client already switches on.
    int64_t expire_time(std::string_view key, bool millis) const;

    // Empties the store and its counters.  FLUSHALL and FLUSHDB are the same
    // thing here because there is one keyspace: this cache has no SELECT-able
    // databases, so there is no second one to leave behind.
    // `sync` frees the old tables before it returns (FLUSHALL SYNC); otherwise a big store is freed off the loop.
    void flush_all(bool sync = false);

    // --- Hashes ---
    // `created` is told whether the field is new, which is what HSET counts; an overwritten field loses its
    // deadline unless `keep_ttl`, as HINCRBY keeps it.
    bool hset(std::string_view key, std::string_view field, std::string_view val,
              bool* created = nullptr, bool keep_ttl = false);
    std::optional<std::string_view> hget(std::string_view key, std::string_view field) const;
    bool hdel(std::string_view key, std::string_view field);
    int hlen(std::string_view key) const;
    const hash_inner* hash_ptr(std::string_view key) const;

    // --- TTL / Expiry ---
    // Both of these saturate: the deadline an absurd TTL means is "never" or
    // "long gone", never a signed overflow, and the two interpreters hand them
    // a client's number unchecked.
    bool set_expiry(std::string_view key, int64_t seconds);
    // EXPIRE, PEXPIRE, EXPIREAT and PEXPIREAT are one decision with four
    // spellings, so it is made here rather than four times over two
    // interpreters: a deadline that has already passed is a DELETION, and the
    // answer is about whether the key was there to be given one at all.
    // Redis's three answers, and it cannot be a bool -- "I deleted it" and "I
    // armed it" are both 1 to the client and only one of them arms a timer.
    enum class expire_result { no_such_key, armed, deleted };
    // `unix_ms`, when given, is the absolute deadline `n` was computed from, set exactly so PEXPIRETIME reads it back.
    expire_result expire_in(std::string_view key, int64_t n, bool millis, int64_t unix_ms = INT64_MIN);
    int64_t get_ttl(std::string_view key) const;    // -1 = no ttl, -2 = key not found
    bool persist(std::string_view key);
    void check_expiry(std::string_view key);
    // While a transaction or a script runs, every deadline is judged at the moment it began, as Redis's commands
    // there see one clock; true when this call froze it, so only the outermost thaws it.
    bool freeze_clock()
    {
        if (m_frozen.time_since_epoch().count() != 0) return false;
        m_frozen = std::chrono::steady_clock::now();
        return true;
    }
    void thaw_clock() { m_frozen = {}; }
    std::chrono::steady_clock::time_point clock_now() const
    {
        if (__builtin_expect(m_frozen.time_since_epoch().count() == 0, 1)) return std::chrono::steady_clock::now();
        return m_frozen;
    }
    std::vector<std::string> sweep_expired();  // removes expired keys, returns their names
    // The same from where the last call stopped until a millisecond or 10,000 keys are spent; `more` says the table's
    // end was not reached, and the next call goes on from there.
    std::vector<std::string> sweep_some_expired(bool& more);
    // The keyspace's tables rebuilt for what they hold once mostly empty, between commands, where no iterator is held.
    // Inline and one compare while nothing was erased since the last, since every command asks.
    void settle_tables()
    {
        const uint64_t e = key_table_erasures.load(std::memory_order_relaxed);
        if (__builtin_expect(e == m_settled_at, 1))
            return;
        m_settled_at = e;
        settle_tables_now();
    }
    void settle_tables_now();
    bool has_expiry_keys() const { return !m_expiry.empty() || m_mttl_live != 0; }

    // --- The deadlines of hash fields and set members (member_ttl.h), in unix milliseconds ---
    // Whether any member of any key has a deadline: one test on a path while none does.
    bool has_member_ttls() const { return m_mttl_live != 0; }
    // The deadline of `m` in `key`, -1 for none.
    int64_t member_ttl(std::string_view key, std::string_view m) const
    {
        if (m_mttl.empty()) return member_deadlines::none;
        auto it = m_mttl.find(key);
        return it == m_mttl.end() ? member_deadlines::none : it->second.get(m);
    }
    // Every deadline `key` holds, null when it never held one.
    const member_deadlines* member_ttls(std::string_view key) const
    {
        if (m_mttl.empty()) return nullptr;
        auto it = m_mttl.find(key);
        return it == m_mttl.end() ? nullptr : &it->second;
    }
    // Whether `key` was ever given a member deadline, which is what makes Redis name its encoding listpackex.
    bool member_ttl_capable(std::string_view key) const
    {
        const member_deadlines* d = member_ttls(key);
        return d && !d->is_template();
    }
    // `m` of `key` due at `at`, or without a deadline when `at` is negative; the key is marked as holding them.
    void set_member_ttl(std::string_view key, std::string_view m, int64_t at) { put_member_ttl(key, m, at, true); }
    // The mark alone, for a value restored with it and no deadline.
    void mark_member_ttl_capable(std::string_view key) { put_member_ttl(key, {}, member_deadlines::none, true, true); }
    // A hash HIMPORT SET made, named a template until one of its fields is given a deadline.
    void mark_template(std::string_view key)
    {
        put_member_ttl(key, {}, member_deadlines::none, true, true);
        if (auto it = m_mttl.find(key); it != m_mttl.end()) it->second.set_template(true);
    }
    bool is_template(std::string_view key) const
    {
        const member_deadlines* d = member_ttls(key);
        return d && d->is_template();
    }
    // Every hash HIMPORT SET made that is still a template, for INFO's hash_templates and hash_template_keys.
    template <typename F> void each_template(F&& f) const
    {
        for (const auto& [k, d] : m_mttl)
            if (d.is_template())
                if (const hash_inner* h = hash_ptr(k)) f(*h);
    }
    // A member's deadline gone with the member, one test while no key ever had one.
    void forget_member_ttl(std::string_view key, std::string_view m)
    {
        if (__builtin_expect(!m_mttl.empty(), 0)) put_member_ttl(key, m, member_deadlines::none, false);
    }
    // The members of `key` whose deadline is before `now` taken out, the key with them once empty, and told to the
    // observer; answers how many went.
    size_t expire_members(std::string_view key, int64_t now, bool active);
    // The active sweep: the keys whose earliest deadline passed, until `budget` members went; `more` says the rest.
    size_t sweep_member_ttls(int64_t now, size_t budget, bool& more);
    // Told of each key's members that expired, for the notifications, the followers and the journal.
    using member_expiry_observer = void (*)(void* ctx, std::string_view key, bool hash,
                                            const std::vector<std::string>& members, bool key_gone, bool active);
    void on_member_expired(member_expiry_observer fn, void* ctx) { m_on_mexp = fn; m_on_mexp_ctx = ctx; }
    // Told of a key a read or write found past its deadline and removed, before it goes.
    using key_expiry_observer = void (*)(void* ctx, std::string_view key);
    void on_key_expired(key_expiry_observer fn, void* ctx) { m_on_kexp = fn; m_on_kexp_ctx = ctx; }
    // How many keys have a member with a deadline, INFO's subexpiry.
    size_t member_ttl_keys() const { return m_mttl_live; }
    // The deadlines a STORE of the set algebra gives `members`, op 'i' (the nearest of the sources'), 'u' (the
    // farthest) or 'd' (the first set's), -1 for none; empty when no source has one.
    std::vector<int64_t> merged_member_ttls(char op, const std::string_view* keys, size_t n,
                                            const std::vector<std::string>& members) const;

    // --- Millisecond-precision TTL ---
    bool set_expiry_ms(std::string_view key, int64_t ms);
    // A deadline given as a unix millisecond, kept in the middle of that millisecond so it reads back as itself.
    bool set_expiry_unix_ms(std::string_view key, int64_t unix_ms);
    int64_t get_pttl(std::string_view key) const;  // ms; -1=no ttl, -2=not found
    bool live(std::string_view key) const;
    // get_pttl() after check_expiry(), in one probe of the expiry map.
    int64_t expire_then_pttl(std::string_view key);

    // --- Set if not exists ---
    bool setnx(std::string_view key, std::string_view value);

    // The cursor packs [map index : 8][bucket count : 24][bucket index : 32],
    // and the top six bits are free for a shard tag only while the map index
    // fits in the two below them.
    static constexpr uint8_t scan_last_map = 6;   // m_data, m_lists, m_sets, m_hashes, m_zsets, m_streams, m_ext
    // `value_pattern` is a pointer and not an empty string_view because absent
    // and empty are different requests, the same distinction MATCH "" makes.
    // What one scan call was asked for, beside the cursor and the page size.
    //
    // A struct and not six more parameters, because `scan(0, "*", n, out,
    // nullptr, -1, true)` does not say at the call site which of those is the
    // type and which the values.
    struct scan_filter
    {
        // A numeric range on the value a glob would be matched against.  A value
        // that is not a number matches no range at all, which is a different
        // answer from matching every range -- "30kg" is not thirty.
        struct value_range { double lo, hi; bool lo_inclusive, hi_inclusive; };

        // One thing a key has to satisfy.  `field` names where the value comes
        // from -- a hash field, or the key's own value when it is absent -- and
        // `value` and `range` are what that value has to be.  Both are pointers
        // and not empty values because absent and empty are different requests,
        // the same distinction MATCH "" makes.
        struct predicate
        {
            const std::string_view* field = nullptr;
            const std::string_view* value = nullptr;
            const value_range*      range = nullptr;
        };

        // Four, and a caller asking for a fifth is refused rather than served
        // from the heap: this is built on the stack for every call of a command
        // on the hot path, and four field predicates in one scan is already past
        // what anybody has asked for.
        static constexpr size_t MAX_PREDICATES = 4;
        predicate preds[MAX_PREDICATES]{};
        size_t    pred_count = 0;

        // Which of the five maps to walk, which is what a type filter IS here:
        // the type of a key is the map it lives in.  -1 walks all five, and a
        // name no type has never reaches this -- the caller answers an empty
        // page for that rather than asking for a walk of nothing.
        int  type_map = -1;
        // Within the module types' map, the one kind asked for (0 any).
        uint8_t ext_kind = 0;
        // Put the value after each key, interleaved the way hscan returns field
        // and value.  Restricts to strings unless a field says otherwise, for
        // the reason a value predicate does: nothing else holds one value.
        bool with_values = false;

        // Whether any predicate names a field, which is what decides the map.
        bool wants_hashes() const
        {
            for (size_t i = 0; i < pred_count; i++)
                if (preds[i].field) return true;
            return false;
        }
        bool any_predicate() const { return pred_count != 0; }

        // The one-predicate case, which is most of them, spelled so a call site
        // does not have to build a list to ask one question.
        static scan_filter one(const std::string_view* value = nullptr,
                               int type_map = -1, bool with_values = false,
                               const std::string_view* field = nullptr,
                               const value_range* range = nullptr)
        {
            scan_filter f;
            f.type_map = type_map;
            f.with_values = with_values;
            if (value || field || range)
            {
                f.preds[0] = { field, value, range };
                f.pred_count = 1;
            }
            return f;
        }
    };

    uint64_t scan(uint64_t cursor, std::string_view pattern,
                  size_t count, std::vector<std::string_view>& out,
                  const scan_filter& filter) const;

    // The unfiltered walk, spelled as an overload rather than a default
    // argument: the class is still incomplete where the default would sit, so
    // scan_filter{} cannot be written there.
    uint64_t scan(uint64_t cursor, std::string_view pattern,
                  size_t count, std::vector<std::string_view>& out) const
    { return scan(cursor, pattern, count, out, scan_filter{}); }

    // The map a type name names, or -1 for a name no type has.
    static int scan_map_of_type(std::string_view name);

    // How many keys one map holds, which is O(1) where counting the same thing
    // with a scan is the whole map walked and every key name sent back.
    uint32_t size_of_type(int map) const;

    // The string map alone, which is the only one a value predicate can be
    // answered from, with the page bounded by keys examined rather than keys
    // returned -- see the definition for why those are not the same contract.
    uint64_t scan_values(uint64_t cursor, std::string_view pattern, size_t count,
                         std::vector<std::string_view>& out,
                         const scan_filter& filter) const;

    // The hash map, filtered on what a named field of each hash holds.
    uint64_t scan_hash_field(uint64_t cursor, std::string_view pattern, size_t count,
                             std::vector<std::string_view>& out,
                             const scan_filter& filter) const;

    // --- Atomic increment ---
    // An increment can be refused for two different reasons and the caller has
    // to tell them apart, exactly as zincrby's does: a value that is not a
    // number is about the client's KEY, a sum past int64 is about its
    // arithmetic, and Redis names the second one separately.  not_an_integer
    // carries the memory refusal too, as the `false` it replaces did -- folding
    // that one is an older imprecision and not this enum's.
    enum class incr_result { ok, not_an_integer, would_overflow, wrong_type, out_of_memory };
    incr_result incr(std::string_view key, int64_t delta, int64_t& result);

    // append() sentinels, where npos means the wrong type, because a memory
    // refusal reported as the unchanged length was indistinguishable from a
    // successful append of nothing.
    static constexpr size_t append_wrong_type = std::string::npos;
    static constexpr size_t append_denied     = std::string::npos - 1;
    // A length no std::string can represent, which is a refusal and not a
    // memory verdict: setrange() is the only command whose result length is
    // computed from an argument rather than read off one.
    static constexpr size_t append_too_long   = std::string::npos - 2;
    // The largest string one SETRANGE may build.  The guard used to compare
    // against std::string::max_size(), about 4.6e18, which is what the type
    // can represent and not what a machine can hold -- so every length between
    // the two was accepted and the allocation behind it ended the worker,
    // there being no catch for std::bad_alloc anywhere between cache_store and
    // main().  512 MiB is the ceiling Redis puts on one string, and this cache
    // answers INFO with that dialect.
    static constexpr size_t setrange_max_bytes = 512u * 1024 * 1024;

    size_t append(std::string_view key, std::string_view suffix);  // returns new length
    size_t strlen_key(std::string_view key) const;                  // 0 if missing
    bool getset(std::string_view key, std::string_view newval, std::string& oldval);

    // --- Sorted sets ---
    // 1 added, 0 already there, -1 type conflict -- sadd's answers, and for
    // sadd's reason: a bare false meant either "already there" or "not a
    // sorted set", and every caller had to ask type() to tell them apart.
    // type() walks all five containers, so the ambiguity cost five hash
    // lookups on every update, which is the whole of what ZADD does when a
    // member's score has not moved.
    int    zadd(std::string_view key, double score, std::string_view member);
    bool   zrem(std::string_view key, std::string_view member);
    bool   zscore(std::string_view key, std::string_view member, double& out) const;
    size_t zcard(std::string_view key) const;
    // The rank a member holds counting from the low score, and false when the
    // key or the member is not there -- the two the callers answer alike.
    bool   zrank(std::string_view key, std::string_view member, size_t& out,
                 bool reverse = false) const;
    // Inclusive ends, negative counting from the last, empty when the range is
    // inverted -- the same rules lrange has here.
    void   zrange(std::string_view key, int64_t start, int64_t stop,
                  std::vector<std::pair<std::string_view, double>>& out,
                  bool reverse = false) const;
    // An increment can be refused for two different reasons and the caller has
    // to tell them apart: a type conflict is about the client's KEY, a NaN
    // result is about its arithmetic, and Redis names the second one separately
    // rather than reporting the first.
    enum class zincr_result { ok, type_conflict, not_a_number };
    zincr_result zincrby(std::string_view key, double delta, std::string_view member,
                         double& out);

    // --- Strings, the range and float spellings ---
    // Inclusive ends, negative counting from the last, empty when inverted --
    // the same rules lrange and zrange follow here.
    bool   getrange(std::string_view key, int64_t start, int64_t end, std::string& out) const;
    size_t setrange(std::string_view key, size_t offset, std::string_view value);
    // INCRBYFLOAT in long double as Redis sums it, the stored result's text in `text`; false for a value that is no
    // float or a sum that is none.
    bool   incrbyfloat(std::string_view key, long double delta, std::string& text);
    bool   getdel(std::string_view key, std::string& out);

    // --- Lists, the positional spellings ---
    // 0 ok, -1 no list at the key, -2 index past the end, -3 refused for room.
    int  lset(std::string_view key, int64_t idx, std::string_view val);
    // Removes count occurrences from the head, or from the tail when negative,
    // or every one when zero, and answers how many went.
    int  lrem(std::string_view key, int64_t count, std::string_view val);
    bool ltrim(std::string_view key, int64_t start, int64_t stop);
    // The new length, 0 when the key is absent, -1 when the pivot is not and linsert_refused without room.
    static constexpr int linsert_refused = -2;
    int  linsert(std::string_view key, bool before, std::string_view pivot,
                 std::string_view val);

    // One element from one end of `src` to one end of `dst`, which is the
    // reliable-queue move: the job is never in neither list.  Answers false
    // when src is empty or either key is not a list; src == dst rotates.
    bool lmove(std::string_view src, std::string_view dst,
               bool from_head, bool to_head, std::string& out);

    // --- Sets, the sampling spellings ---
    bool spop(std::string_view key, std::string& out);
    bool srandmember(std::string_view key, std::string& out) const;

    // One collection walked in whole buckets, cursor 0 to start and 0 again
    // when it is done -- SCAN's contract, over one key instead of the
    // keyspace.  A missing key is an immediate 0 with nothing emitted, which
    // is what Redis answers rather than an error.
    // `value_pattern` filters on what each field HOLDS, where `pattern` matches
    // what it is called; absent and empty are different requests, as elsewhere.
    uint64_t hscan(std::string_view key, uint64_t cursor, std::string_view pattern,
                   size_t count,
                   std::vector<std::pair<std::string_view, std::string_view>>& out,
                   const std::string_view* value_pattern = nullptr) const;
    uint64_t sscan(std::string_view key, uint64_t cursor, std::string_view pattern,
                   size_t count, std::vector<std::string_view>& out) const;
    uint64_t zscan(std::string_view key, uint64_t cursor, std::string_view pattern,
                   size_t count,
                   std::vector<std::pair<std::string_view, double>>& out) const;

    // --- Hashes, the field spellings ---
    bool hexists(std::string_view key, std::string_view field) const;
    incr_result hincrby(std::string_view key, std::string_view field, int64_t delta,
                        int64_t& result);
    // 1 set, 0 already there, -1 type conflict -- sadd's answers.
    int  hsetnx(std::string_view key, std::string_view field, std::string_view val);

    // The sorted set at `key` to read, null when there is none: the walks the families do themselves.
    const zset_inner* zset_ptr(std::string_view key) const
    {
        auto it = m_zsets.find(key);
        return it == m_zsets.end() ? nullptr : &it->second;
    }
    // The sorted set at `key` in its big form, its shape charged anew.
    void zset_widen(std::string_view key);

    // --- Sorted sets, by score rather than by rank ---
    // A score range with its two ends each open or closed, walked from the low
    // end or the high one.
    void zrangebyscore(std::string_view key, double min, double max,
                       bool min_incl, bool max_incl, bool reverse,
                       std::vector<std::pair<std::string_view, double>>& out) const;
    // The same with LIMIT `off` `cnt` (cnt negative for all), found by rank, so a page of a large range costs the page.
    void   zrangebyscore(std::string_view key, double min, double max, bool min_incl, bool max_incl, bool reverse,
                         std::vector<std::pair<std::string_view, double>>& out, int64_t off, int64_t cnt) const;
    size_t zcount(std::string_view key, double min, double max,
                  bool min_incl, bool max_incl) const;
    // The lowest-scoring member, or the highest, removed and handed back.
    bool   zpop(std::string_view key, bool highest, std::string& member, double& score);
    size_t zremrangebyrank(std::string_view key, int64_t start, int64_t stop);
    size_t zremrangebyscore(std::string_view key, double min, double max,
                            bool min_incl, bool max_incl);

    // --- Streams ---
    // The stream at `key` or null, touched in the eviction order as a read is.
    const stream_inner* stream_get(std::string_view key) const;
    // The same stream to change, which only stream_change() may do.
    stream_inner* stream_find(std::string_view key);
    // An empty stream made at a `key` that holds nothing, with room admitted
    // for `growth` more, or null when the room is refused.
    stream_inner* stream_make(std::string_view key, size_t growth);
    // Room for the stream at `key` to grow by `growth`, which eviction may not take it for.
    bool stream_admit(std::string_view key, size_t growth) { return check_memory(growth, key); }

    // --- The module types (cache_ext.h): one table for all of them ---
    // The value at `key` when it is of kind `k`; null when there is none, with `wrong` set when the key holds another
    // type.
    ext_object* ext_find(std::string_view key, ext_kind k, bool& wrong);
    const ext_object* ext_get(std::string_view key, ext_kind k, bool& wrong) const;
    // A new value at a key that holds nothing; null when the memory limit refuses it.
    ext_object* ext_make(std::string_view key, std::unique_ptr<ext_object> v);
    // `f(obj)` run on a value with its heap counted again after, as stream_change does.
    template <class F>
    decltype(auto) ext_change(std::string_view key, ext_object& o, F&& f)
    {
        struct settle
        {
            cache_store& st; ext_object& o; std::string_view key; size_t before;
            ~settle() { st.reshape(before, o.heap_bytes()); st.touch_lru(key); }
        } guard{ *this, o, key, o.heap_bytes() };
        return f(o);
    }
    bool ext_admit(std::string_view key, size_t growth) { return check_memory(growth, key); }
    // Every live key holding a module value of kind `k`, as f(key, value), for the commands that read many by a
    // filter and name none (TS.MGET, TS.QUERYINDEX); a key past its deadline is left out.
    template <class F>
    void ext_each(ext_kind k, F&& f) const
    {
        const bool any_ttl = !m_expiry.empty();
        const auto now = any_ttl ? clock_now() : std::chrono::steady_clock::time_point{};
        for (const auto& e : m_ext)
        {
            if (!e.second.p || e.second.p->kind() != k) continue;
            const std::string_view key = e.first;
            if (any_ttl)
                if (const auto x = m_expiry.find(key); x != m_expiry.end() && !(now < x->second)) continue;
            f(key, e.second.p.get());
        }
    }
    // Whether `key` holds a value of any kind but the store's own six, and which.
    const ext_object* ext_any(std::string_view key) const;
    // A string value edited in place: made (empty) when missing and `create`, grown to `min_len` with zero bytes, `f`
    // run on it and its bytes counted again; the codes say why nothing was done.
    enum class edit_result { ok, missing, wrong_type, denied };
    template <class F>
    edit_result string_edit(std::string_view key, size_t min_len, bool create, F&& f)
    {
        check_expiry(key);
        auto it = m_data.find(key);
        if (it == m_data.end())
        {
            if (has_type_conflict_for_string(key)) return edit_result::wrong_type;
            if (!create) return edit_result::missing;
            if (!check_memory(stored_string(min_len) + new_key_cost(key.size()), key)) return edit_result::denied;
            it = m_data.emplace(std::string(key), std::string(min_len, '\0')).first;
            track_add(entry_cost(it->first, it->second));
        }
        else if (it->second.size() < min_len)
        {
            if (m_max_memory != 0)
            {
                const size_t held = stored_string(it->second), want = rewritten_string(it->second, min_len);
                if (want > held && !check_memory(want - held, key)) return edit_result::denied;
                it = m_data.find(key);
                if (it == m_data.end()) return edit_result::denied;
            }
        }
        track_sub(stored_string(it->second));
        if (it->second.size() < min_len) it->second.resize(min_len, '\0');
        f(it->second);
        track_add(stored_string(it->second));
        touch_lru(key);
        encoding_raw(key);
        return edit_result::ok;
    }
    // A string's bytes, null when missing; `wrong` when another type is there.
    const std::string* string_peek(std::string_view key, bool& wrong);
    // One key's whole value and deadline as DUMP's payload (cache_ext.cpp), and the key made from one; false where
    // the key is missing or the payload is not one.
    bool dump_key(std::string_view key, std::string& out);
    enum class restore_result { ok, busy, bad_payload, bad_format, denied };
    // How DUMP writes a payload and RESTORE checks one: rdbcompression and DEBUG SET-SKIP-CHECKSUM-VALIDATION.
    struct dump_opts
    {
        bool compress{true}, skip_check{false};
    };
    dump_opts& dump_options() { return m_dump; }
    // stream-node-max-entries and stream-node-max-bytes, which every stream's next block follows.
    stream_log::node_limits& stream_node_limits() { return m_stream_node; }
    // `whole` is a follower's or a journal's copy, which keeps what ties a value to others (a series' rules and source);
    // a client's RESTORE leaves those behind, as Redis does.
    restore_result restore_key(std::string_view key, std::string_view payload, int64_t ttl_ms, bool replace,
                               bool whole = false);
    // DUMP's payload of a module value, or with `saved` the form a snapshot brings back, as Redis's RDB does.
    static void dump_value(const ext_value& v, std::string& out, bool saved = false);
    // The value in Redis's RDB object format (cache_rdb.cpp): strings, lists, sets, sorted sets and hashes, false for
    // any other type, which keeps this cache's own payload.
    bool dump_rdb(std::string_view key, std::string& out) const;
    // The same value's type byte and body alone, as an RDB file holds it after the key.
    bool rdb_value(std::string_view key, std::string& out, bool compress) const;
    // The type name, encoding and element count OBJECT and MEMORY read.
    std::string_view encoding(std::string_view key) const;
    // The elements Redis's lazyfree counts for this key's value (LAZYFREE_THRESHOLD is 64).
    size_t free_effort(std::string_view key) const;
    // Redis's lazyfree switches for the deletes the server makes itself, and the values over its threshold they freed.
    struct lazy_switches { bool server_del{false}, expire{false}, eviction{false}; };
    lazy_switches& lazy_free() { return m_lazy; }
    uint64_t& lazyfreed() { return m_lazyfreed; }
    // del() of a value the server replaces (SET over another type, SORT STORE), counted under lazyfree-lazy-server-del.
    bool del_replaced(std::string_view key) { note_lazy(key, m_lazy.server_del); return del(key); }
    // OBJECT ENCODING's limits as CONFIG SET names them, Redis 8.12's defaults until it does.
    struct enc_limits
    {
        int64_t list_size{-2};
        int64_t hash_entries{512}, hash_value{64};
        int64_t set_intset{512}, set_entries{128}, set_value{64};
    };
    enc_limits& encoding_limits()
    {
        // The keys written under the old limits are looked at under them before the caller changes one.
        m_enc_track = true;
        encoding_settle();
        return m_enc_lim;
    }
    // Once an encoding was asked for, each write's keys are looked at before the next command, so a form Redis leaves
    // only upwards is kept even when nobody looked between the growing and the shrinking.
    bool encoding_tracked() const { return m_enc_track; }
    void encoding_note(std::string_view key) { m_enc_pending.emplace_back(key); }
    void encoding_settle() const
    {
        if (m_enc_pending.empty()) return;
        std::vector<std::string> keys;
        keys.swap(m_enc_pending);
        for (const std::string& k : keys) encoding_read(k);
    }
    // A key whose encoding is past what its contents alone say (a string APPEND made raw, a list still a quicklist
    // while it shrinks, a set or hash that once outgrew its packed form) holds it until the key goes.
    void encoding_forget(std::string_view key)
    {
        if (__builtin_expect(!m_enc_held.empty(), 0))
            encoding_drop(key);
    }
    // The rare half of encoding_forget, kept out of line so every write inlines only the emptiness test.
    [[gnu::cold, gnu::noinline]] void encoding_drop(std::string_view key)
    {
        m_enc_held.erase(std::string(key));
        if (!m_enc_qlen.empty()) m_enc_qlen.erase(std::string(key));
    }
    void encoding_forget_all()
    {
        m_enc_held.clear();
        m_enc_qlen.clear();
    }
    // A list held as a quicklist whatever its size, as Redis keeps one it loaded in that form, until it shrinks.
    void encoding_quick(std::string_view key, size_t len)
    {
        m_enc_held[std::string(key)] = enc_quick;
        m_enc_qlen[std::string(key)] = len;
    }
    static constexpr uint8_t enc_raw = 8, enc_quick = 1, enc_set_listpack = 1, enc_table = 2;
    void encoding_raw(std::string_view key) { m_enc_held[std::string(key)] = enc_raw; }

    // `f` run on the stream at `key` with whatever its heap moved by charged,
    // the one way a stream changes so the books cannot miss a change.
    template <class F>
    decltype(auto) stream_change(std::string_view key, stream_inner& s, F&& f)
    {
        struct settle
        {
            cache_store& st; stream_inner& s; std::string_view key; size_t before;
            ~settle() { st.reshape(before, s.heap_bytes()); st.touch_lru(key); }
        } guard{ *this, s, key, s.heap_bytes() };
        return f(s);
    }

    // What a stream costs beside the key entry a string would have, the part
    // of it that is not heap.
    static constexpr size_t stream_entry_extra =
        sizeof(stream_inner) > sizeof(std::string) ? sizeof(stream_inner) - sizeof(std::string) : 0;

    // The difference between "not there" and "there as something else", asked
    // only when a read has already MISSED its own container -- so a hit pays
    // nothing and a pure single-type store pays four empty() tests.
    //
    // `expect` is the container the caller looked in: 's' string, 'l' list,
    // 't' set, 'h' hash, 'z' sorted set, 'x' stream.
    bool holds_other_type(std::string_view key, char expect) const;

    // --- Type / Keys ---
    std::string_view type(std::string_view key) const;
    // returns "string", "list", "set", "hash", or "none"
    void keys(std::string_view pattern, std::vector<std::string_view>& out) const;

    // --- General ---
    bool del(std::string_view key);

    // Remove a key from whichever container holds it, with the element
    // counters and the memory tally, and nothing else -- the caller owns the
    // expiry entry and the LRU.  One chain, because three copies of it left
    // two without m_zsets.
    bool drop_value(std::string_view key);
    uint32_t size() const;
    bool exists(std::string_view key) const;

    // `prefix` is written ahead of the dump's magic and `offset` skipped on
    // the way in, both defaulting to nothing -- and take_owned() moves every
    // key this shard owns out of a dump just read, deadline included, so a key
    // five seconds from expiring stays five seconds from expiring.
    void adopt_owned(cache_store& other, uint32_t shard_index, uint32_t shard_count);

    bool save(std::string_view path, std::string_view prefix = {}) const;
    // FUNCTION's libraries as FUNCTION DUMP writes them (cache_core_c.cpp keeps it), saved beside a dump as
    // <path>.functions, read back by load(), and sent to a follower with the keys; `functions_gen` counts the loads.
    std::string functions_blob;
    uint64_t functions_gen{0};
    bool load(std::string_view path, size_t offset = 0);
    // What a key costs in memory, its name and its books included (MEMORY USAGE).
    size_t memory_usage(std::string_view key) const { return key_cost(key); }
    // Adds the keys shard `shard_index` of `shard_count` owns out of a dump, read straight off the file so a reshard
    // never holds a whole dump beside its own slice; what it cannot map is loaded whole and adopted, as before.
    bool load_owned(std::string_view path, size_t offset, uint32_t shard_index, uint32_t shard_count);

    // --- Eviction / Memory ---
    void set_max_memory(size_t bytes);
    size_t get_max_memory() const { return m_max_memory; }
    // Payload plus the cost of the containers holding it, because counting
    // payload alone read 10 MB where the process had grown by 111 MB.
    size_t get_memory_used() const { return m_current_memory + structural_overhead() + m_external_memory; }
    // Bytes an owner holds beside the store for the store's keys (the FT.* indexes), counted with its own against
    // the limit and said in every figure of what it uses.
    void set_external_memory(size_t bytes) { m_external_memory = bytes; }
    void set_eviction(eviction_policy policy);
    eviction_policy get_eviction() const { return m_eviction; }
    // How many keys the memory limit has evicted since the store was made.
    uint64_t evicted() const { return m_evicted; }
    // How many keys carry a deadline, and a sample of up to `n` of their remaining milliseconds summed.
    size_t expires_count() const { return m_expiry.size(); }
    int64_t ttl_sample_ms(size_t n, size_t& seen) const;
    // INFO keysizes: per type (strings by length; lists, sets, sorted sets, hashes, streams by items), how many
    // values fall in each power of two, bin 0 holding the empty ones and bin i+1 those from 2^i to 2^(i+1)-1.
    struct key_size_bins
    {
        uint64_t v[6][65]{};
    };
    void key_sizes(key_size_bins& out) const;
    // Each evicted key's name appended to `log` while one is given and it holds fewer than evict_log_max, for an owner
    // that keeps something a key outside the store; a count ahead of the log says names were left out.
    static constexpr size_t evict_log_max = 65536;
    void log_evictions(std::vector<std::string>* log) { m_evict_log = log; }
    // BLESS ... NO-EVICT: keys eviction never takes, the mark leaving with the key (and moving with RENAME).
    bool blessed(std::string_view key) const { return !m_blessed.empty() && m_blessed.find(key) != m_blessed.end(); }
    void bless(std::string_view key, bool on)
    {
        if (on) m_blessed.emplace(key);
        else if (auto it = m_blessed.find(key); it != m_blessed.end()) m_blessed.erase(it);
    }
    const std::unordered_set<std::string, string_hash, string_equal>& blessed_keys() const { return m_blessed; }
    // Told of each key a module type's value is made at, while keyspace notifications ask for "new".
    void on_new(void (*fn)(void*, std::string_view), void* ctx) { m_on_new = fn; m_on_new_ctx = ctx; }
    // While a script flagged allow-oom runs, its writes are admitted past maxmemory, as Redis admits them.
    bool oom_allowed{false};
    // Inline fast-path: most configs have no memory limit
    bool check_memory(size_t needed)
    {
        if (__builtin_expect(m_max_memory == 0, 1))
            return true;
        if (oom_allowed)
            return true;
        if (__builtin_expect(get_memory_used() + needed <= m_max_memory, 1))
            return true;
        return try_evict(needed, nullptr);
    }

    // The same admission check on behalf of a named key try_evict() may not
    // take, because eviction of the key being written invalidated held
    // iterators, destroyed values for writes that were then refused, and
    // turned APPEND into a silent truncation.
    bool check_memory(size_t needed, std::string_view key)
    {
        if (__builtin_expect(m_max_memory == 0, 1))
            return true;
        if (oom_allowed)
            return true;
        if (__builtin_expect(get_memory_used() + needed <= m_max_memory, 1))
            return true;
        return try_evict(needed, &key);
    }

    // Serialize all data as text commands into buf, for the initial full sync
    // when a follower connects.
    void dump_commands(std::string& buf) const;
    // The keyspace as a Redis RDB a Redis replica loads (strings, lists, sets, hashes and sorted sets with their
    // deadlines, member and field deadlines included); the count of keys of other types, which are left out.
    size_t rdb_snapshot(std::string& out) const;
    // Only the keys shard `shard_i` of `shard_n` owns, for one shard of a sharded follower.
    void dump_commands(std::string& buf, uint32_t shard_i, uint32_t shard_n) const;

    // --- Pub/Sub ---
    // Each says whether the subscription set changed, because the count a
    // client is answered with must not move for a repeat or a stranger.
    bool subscribe(int fd, std::string_view channel);
    bool unsubscribe(int fd, std::string_view channel);
    void unsubscribe_all(int fd);

    // Pattern subscriptions, kept apart from the exact ones because they are
    // matched and not looked up: every publish walks this map, and nothing
    // walks the other.
    bool psubscribe(int fd, std::string_view pattern);
    bool punsubscribe(int fd, std::string_view pattern);
    void punsubscribe_all(int fd);

    // What `fd` holds in one of the two maps, for an UNSUBSCRIBE that names
    // nothing and so means all of them.
    std::vector<std::string> subscriptions_of(int fd, bool patterns) const;
    // `name` out of `fd`'s own set in `by_fd`, the set gone once empty.
    void forget(std::unordered_map<int, std::unordered_set<std::string, string_hash, string_equal>>& by_fd, int fd,
                std::string_view name);
    bool has_patterns() const { return !m_patterns.empty(); }
    const channel_map& patterns() const { return m_patterns; }

    // Told when a channel gains its first subscriber here or loses its last,
    // which is what a shard's channel filter is kept from.
    using channel_observer = void (*)(void* ctx, std::string_view channel, bool present);
    void set_channel_observer(channel_observer fn, void* ctx)
    {
        m_chan_observer     = fn;
        m_chan_observer_ctx = ctx;
    }
    const std::unordered_set<int>* get_subscribers(std::string_view channel) const;
    size_t channel_count() const { return m_channels.size(); }
    const channel_map& channels() const { return m_channels; }

    // Shard channels (SSUBSCRIBE), a namespace of their own beside the channels; unsubscribe_all() drops them too.
    bool ssubscribe(int fd, std::string_view channel);
    bool sunsubscribe(int fd, std::string_view channel);
    std::vector<std::string> ssubscriptions_of(int fd) const;
    size_t ssubscription_count(int fd) const;
    const std::unordered_set<int>* get_ssubscribers(std::string_view channel) const;
    const channel_map& schannels() const { return m_schannels; }

private:
    bool has_type_conflict_for_string(std::string_view key) const;
    bool has_type_conflict_for_list(std::string_view key) const;
    bool has_type_conflict_for_set(std::string_view key) const;
    bool has_type_conflict_for_hash(std::string_view key) const;
    bool has_type_conflict_for_zset(std::string_view key) const;
    bool has_type_conflict_for_stream(std::string_view key) const;

    bool save_v2(std::string_view path, std::string_view prefix) const;
    // `owner_count` 0 replaces everything with the dump; otherwise it adds what shard `owner_index` owns.
    bool load_v2(const char* data, size_t size, uint32_t owner_index = 0, uint32_t owner_count = 0);
    bool load_v2_stream(std::ifstream& file);  // legacy fallback
    bool load_v1(std::ifstream& file, uint32_t first_key_len);

    // Take ownership of one entry restored by load() with the bookkeeping a
    // live write would have done, because inserting straight into the
    // containers left an empty LRU and an unenforceable maxmemory.
    void adopt_loaded_string(std::string&& key, std::string&& value);
    void adopt_loaded_list(std::string&& key, list_inner&& deq);
    void adopt_loaded_set(std::string&& key, set_inner&& members);
    void adopt_loaded_hash(std::string&& key, hash_inner&& fields);
    void adopt_loaded_zset(std::string&& key, zset_inner&& members);
    void adopt_loaded_stream(std::string&& key, stream_inner&& s);
    void adopt_loaded_ext(std::string&& key, ext_value&& v);
    void adopt_loaded_member_ttls(const std::string& key, const std::vector<std::pair<std::string, int64_t>>& due,
                                  int64_t now);

    // Populate the eviction order from data already resident, needed when a
    // limit is switched on after the fact.
    void rebuild_lru();

    // Inline for the usual state, no memory limit, since every read and write asks.
    void touch_lru(std::string_view key)
    {
        if (__builtin_expect(m_max_memory != 0, 0))
            touch_lru_ordered(key);
    }
    void touch_lru_ordered(std::string_view key);

    // Takes a key out of the eviction order, with the bytes its copy there cost.
    void drop_lru(std::string_view key);

    // `protect`, when not null, names the key try_evict() may not take -- the
    // one the calling write is about to touch.
    bool try_evict(size_t needed, const std::string_view* protect);

    // Keeps a two-key write's source out of try_evict()'s reach for as long as it is in scope.
    struct pin_source
    {
        cache_store& store;
        pin_source(cache_store& s, const std::string_view& key) : store(s) { store.m_pinned = &key; }
        ~pin_source() { store.m_pinned = nullptr; }
        pin_source(const pin_source&) = delete;
        pin_source& operator=(const pin_source&) = delete;
    };

    // Drop the key's expiry, as Redis specifies for SET without KEEPTTL,
    // called at the point a write is known to be going ahead -- doing it on
    // the way in stripped the TTL off keys whose write was then refused.
    void drop_expiry(std::string_view key);

    // LPUSH and RPUSH, which differ only in the end they write.
    size_t push(std::string_view key, std::string_view val, bool front);

    // The accounting of one element gone from the front or back of a list,
    // and the key with it once the list is empty.
    void after_pop(list_map::iterator it, std::string_view key, size_t elem_cost,
                   size_t shape_before);

    // A member's score moved, with the change it makes to the set's shape.
    void rescore(zset_inner& z, std::string_view member, double old, double score);

    // Moves or copies one key within its own map with the books kept,
    // answering false when `src` is not in it; `elems` counts the map's
    // elements, and is null for strings.
    template <typename Map>
    bool move_one(Map& m, size_t* elems, std::string_view src, std::string_view dst, bool keep);

    // What a key's value holds in the books, its elements' overheads included,
    // and what the whole key does, name, LRU and deadline too; 0 if absent.
    size_t value_cost(std::string_view key) const;
    size_t key_cost(std::string_view key) const;

    // Structural cost of the containers in bytes per entry, measured on this
    // toolchain and covering the fixed part only, because the heap block a
    // string takes past its SSO buffer depends on the length and is charged at
    // the payload sites.
    static constexpr size_t key_entry_overhead    = 74;
    static constexpr size_t lru_entry_overhead    = 105;
    static constexpr size_t expiry_entry_overhead = 64;
    static constexpr size_t list_elem_overhead    = 32;
    static constexpr size_t set_elem_overhead     = 64;
    // The table form's; a packed hash (field_map.h) costs less, so it is
    // charged more than it holds, which is the safe side of a memory bound.
    static constexpr size_t hash_field_overhead   = 74;
    // A member of a big set is its block, a leaf entry and an index slot, under
    // this even in a leaf a quarter full; a packed one is charged the same.
    static constexpr size_t zset_member_overhead  = 74 + 64;

    // Longest string libstdc++ keeps inside the string object, derived rather
    // than written as 15, so a different layout moves this number instead of
    // silently invalidating it.
    static constexpr size_t sso_capacity =
        sizeof(std::string) - sizeof(char*) - sizeof(size_t) - 1;
    static_assert(sso_capacity >= 7 && sso_capacity < sizeof(std::string),
                  "std::string is not laid out the way this accounting assumes");

    // Bytes glibc malloc actually spends on a request, header and rounding
    // included, because those are resident memory like any other.
    static constexpr size_t malloc_chunk(size_t request) { return malloc_chunk_bytes(request); }

    // What one stored string costs given its length, where inside the SSO
    // limit only the length is added and past it the separate block is the
    // whole cost -- assuming capacity equals size, which is true of every
    // string this class creates.
    static constexpr size_t stored_string(size_t len)
    {
        return len <= sso_capacity ? len : malloc_chunk(len + 1);
    }

    // The same cost read off a string that exists, using capacity rather than
    // length, because assign() never hands a buffer back and APPEND doubles
    // rather than fitting.
    static size_t stored_string(const std::string& s)
    {
        return s.capacity() <= sso_capacity ? s.size() : malloc_chunk(s.capacity() + 1);
    }

    // A key, which lives inside its table entry and is charged as the string
    // it replaced would have been, so the constants above still hold.
    static constexpr size_t stored_string(std::string_view k)
    {
        return stored_string(k.size());
    }

    // What an existing string will cost once it holds `new_len` bytes, which
    // is the figure a write over an existing value is admitted against,
    // because libstdc++ reallocates to twice the old capacity and keeps the
    // buffer when it does not.
    static size_t rewritten_string(const std::string& s, size_t new_len)
    {
        const size_t cap = s.capacity();
        if (new_len <= cap)                   // the buffer already paid for is kept
            return cap <= sso_capacity ? new_len : malloc_chunk(cap + 1);
        return malloc_chunk((new_len < 2 * cap ? 2 * cap : new_len) + 1);
    }

    // The LRU keeps one further copy of the key and nothing else counts its
    // bytes, tracked by touch_lru/drop_lru because those two decide whether a
    // key is in the LRU at all.
    static constexpr size_t lru_key_copies(size_t key_len)
    {
        return key_len <= sso_capacity ? 0 : malloc_chunk(key_len + 1);
    }

    // What a brand new key costs, added by callers to what they pass
    // check_memory so admission and the limit are measured the same way, and
    // taking the length because both the key's block and the LRU's copies turn
    // on it.
    size_t new_key_cost(size_t key_len) const
    {
        return stored_string(key_len) + key_entry_overhead
             + (m_max_memory != 0 ? lru_entry_overhead + lru_key_copies(key_len) : 0);
    }

    // Accounted payload of one whole key for the removal paths, in one place,
    // because five hand-written copies of this loop is a permanent error in
    // the reported figure waiting to happen.
    static size_t entry_cost(std::string_view key, const std::string& val);
    static size_t entry_cost(std::string_view key, const list_inner& deq);
    static size_t entry_cost(std::string_view key, const set_inner& members);
    static size_t entry_cost(std::string_view key, const hash_inner& fields);
    static size_t entry_cost(std::string_view key, const zset_inner& members);
    // A stream counts its own heap, so this is O(1) where the others walk.
    static size_t entry_cost(std::string_view key, const stream_inner& s)
    {
        return stored_string(key) + stream_entry_extra + s.heap_bytes();
    }
    static size_t entry_cost(std::string_view key, const ext_value& v)
    {
        return stored_string(key) + (v.p ? v.p->heap_bytes() : 0);
    }

    // One open-addressed slot, of which every per-element overhead above
    // includes at least one.
    static constexpr size_t slot_bytes = sizeof(uint64_t);
    // A list's and a set's table entry are this much wider than the string
    // entry key_entry_overhead was measured on.
    static constexpr size_t list_entry_extra = sizeof(list_inner) - sizeof(std::string);
    static constexpr size_t set_entry_extra  = sizeof(set_inner) - sizeof(std::string);
    static_assert(sizeof(list_inner) >= sizeof(std::string) && sizeof(set_inner) >= sizeof(std::string));

    static size_t heap_chunk(size_t request) { return request ? malloc_chunk(request) : 0; }
    static size_t over(size_t held, size_t charged) { return held > charged ? held - charged : 0; }

    // What a collection's own blocks hold past what its per-element figures
    // already charge for them, so a collection is charged for its packed
    // buffer's room, segment blocks and map, table and slots, skiplist head, or
    // the room its values' blocks keep, however it came to hold them.
    static size_t shape_cost(const list_inner::footprint& f)
    {
        // A packed element's bytes are charged as its string and its two length
        // bytes out of its overhead; a block is B strings at the overhead each.
        if (f.packed)
            return list_entry_extra
                 + over(heap_chunk(f.pack_heap), f.pack_size + f.n * (list_elem_overhead - 2));
        return list_entry_extra + f.spare
             + over(f.seg.blocks * malloc_chunk(sizeof(std::string) * seg_list::B)
                    + heap_chunk(f.seg.map_cap * sizeof(std::string*)),
                    f.n * list_elem_overhead);
    }
    static size_t shape_cost(const hash_inner::footprint& f)
    {
        if (f.packed)
            return over(heap_chunk(f.pack_heap), f.pack_size + f.n * (hash_field_overhead - 2));
        return f.spare + over(malloc_chunk(sizeof(hash_inner::table)) + heap_chunk(f.slots * slot_bytes),
                              f.n * slot_bytes);
    }
    static size_t shape_cost(const zskiplist::footprint& f)
    {
        // A packed member is framed by at most a tag, an 8-byte score and two
        // length bytes.
        if (!f.big)
            return over(heap_chunk(f.pack_heap), f.pack_size + f.n * (zset_member_overhead - 11));
        return over(malloc_chunk(zskiplist::head_bytes) + malloc_chunk(zskiplist::index_bytes)
                    + heap_chunk(f.index_slots * slot_bytes), f.n * slot_bytes);
    }
    static size_t set_shape_cost(size_t slots, size_t n)
    {
        return set_entry_extra + over(heap_chunk(slots * slot_bytes), n * slot_bytes);
    }
    static size_t shape_cost(const list_inner& l) { return shape_cost(l.now()); }
    static size_t shape_cost(const hash_inner& h) { return shape_cost(h.now()); }
    static size_t shape_cost(const zset_inner& z) { return shape_cost(z.order.now()); }
    static size_t shape_cost(const set_inner& s)  { return set_shape_cost(s.bucket_count(), s.size()); }

    // What one more element grows a collection's shape by, which is admitted
    // with it, a null collection being a key not there yet.
    size_t push_growth(const list_inner* l, size_t len, bool front) const
    {
        if (m_max_memory == 0) return 0;
        if (!l) return shape_cost(list_inner{}.after_push(len, front));
        return over(shape_cost(l->after_push(len, front)), shape_cost(*l));
    }
    size_t field_growth(const hash_inner* h, std::string_view f, size_t vlen,
                        const std::string_view* old) const
    {
        if (m_max_memory == 0) return 0;
        if (!h) return shape_cost(hash_inner{}.after_set(f, vlen, nullptr));
        return over(shape_cost(h->after_set(f, vlen, old)), shape_cost(*h));
    }
    size_t member_growth(const zset_inner* z, double score, size_t len) const
    {
        if (m_max_memory == 0) return 0;
        if (!z) return shape_cost(zskiplist().after_insert(score, len));
        return over(shape_cost(z->order.after_insert(score, len)), shape_cost(*z));
    }
    size_t set_growth(const set_inner* s) const
    {
        if (m_max_memory == 0) return 0;
        if (!s) return set_shape_cost(set_inner{}.capacity_after_insert(), 1);
        return over(set_shape_cost(s->capacity_after_insert(), s->size() + 1), shape_cost(*s));
    }

    // A write's change of shape, charged as measured after it rather than as
    // predicted, so the books follow the containers exactly.
    void reshape(size_t before, size_t after) { track_add(after); track_sub(before); }

    // Derived from live container sizes rather than tracked incrementally, so
    // it cannot drift, with every term O(1).
    size_t structural_overhead() const
    {
        return (m_data.size() + m_lists.size() + m_sets.size() + m_hashes.size()
                + m_zsets.size() + m_streams.size() + m_ext.size()) * key_entry_overhead
             + m_lru.size() * lru_entry_overhead
             + m_expiry.size()  * expiry_entry_overhead
             + m_list_elems     * list_elem_overhead
             + m_set_elems      * set_elem_overhead
             + m_hash_fields    * hash_field_overhead
             + m_zset_members   * zset_member_overhead
             + m_mttl.size()    * key_entry_overhead
             + m_mttl_members   * member_deadlines::per_member;
    }

    // Inline memory tracking — called on every set/del, must be fast
    void track_add(size_t bytes) { m_current_memory += bytes; }
    void track_sub(size_t bytes)
    {
        if (__builtin_expect(bytes > m_current_memory, 0))
            m_current_memory = 0;
        else
            m_current_memory -= bytes;
    }

    string_map m_data;
    list_map m_lists;
    set_map m_sets;
    hash_map m_hashes;
    zset_map m_zsets;
    stream_map m_streams;
    ext_map m_ext;
    expiry_map m_expiry;
    // Deadlines past this clock's far end (Redis takes any unix millisecond up to 2^63), which a nanosecond steady
    // point cannot hold: such a key's point is a tag a whole number of milliseconds under the far end, so it survives
    // RENAME's round trip through milliseconds, and the tag's unix milliseconds are kept here and in reverse.
    std::unordered_map<int64_t, int64_t> m_far_at;
    std::unordered_map<int64_t, int64_t> m_far_tag;
    int64_t m_far_next{1};
    std::chrono::steady_clock::time_point far_deadline(int64_t unix_ms);
    // The unix milliseconds a far tag stands for, -1 for an ordinary deadline.
    int64_t far_unix_ms(std::chrono::steady_clock::time_point tp) const;
    // A loaded deadline `left` ms after `now`, a far tag past the clock's end (at `unix_ms` when the dump gave it).
    std::chrono::steady_clock::time_point deadline_loaded(std::chrono::steady_clock::time_point now, int64_t left,
                                                          int64_t unix_ms);
    // What is left of `tp` in milliseconds, a far tag's counted from the wall clock.
    int64_t left_ms(std::chrono::steady_clock::time_point tp, std::chrono::steady_clock::time_point now) const;
    // The hash fields' and set members' own deadlines, by key, and each key by its earliest for the active sweep (the
    // views name the table's own entries, which never move); how many keys hold one, and how many deadlines in all.
    mttl_map m_mttl;
    std::set<std::pair<int64_t, std::string_view>> m_mttl_due;
    size_t m_mttl_live{0};
    size_t m_mttl_members{0};
    member_expiry_observer m_on_mexp{nullptr};
    void* m_on_mexp_ctx{nullptr};
    enc_limits m_enc_lim;
    // What encoding() learned and keeps: per key the lowest form it may still report (see encoding_forget).
    mutable std::unordered_map<std::string, uint8_t> m_enc_held;
    // A held quicklist's length when last looked at, so only a list that shrank since can go back to a listpack.
    mutable std::unordered_map<std::string, size_t> m_enc_qlen;
    mutable std::vector<std::string> m_enc_pending;
    std::string_view encoding_read(std::string_view key) const;
    mutable bool m_enc_track{false};
    dump_opts m_dump;
    stream_log::node_limits m_stream_node;
    // RESTORE of a payload in this cache's own format, and of one in Redis's.
    restore_result restore_own(std::string_view key, std::string_view payload, int64_t ttl_ms, bool replace, bool whole);
    restore_result restore_rdb(std::string_view key, std::string_view payload, int64_t ttl_ms, bool replace);
    key_expiry_observer m_on_kexp{nullptr};
    std::chrono::steady_clock::time_point m_frozen{};
    void* m_on_kexp_ctx{nullptr};
    void put_member_ttl(std::string_view key, std::string_view m, int64_t at, bool mark, bool mark_only = false);
    // The key's deadlines gone with the key.
    void drop_member_ttls(std::string_view key);
    // The deadlines of `src` given to `dst` too (COPY) or instead (RENAME).
    void carry_member_ttls(std::string_view src, std::string_view dst, bool keep);
    size_t member_ttl_cost(std::string_view key) const;
    // A small hash's fields kept in the order Redis's listpackex keeps them, `f`'s deadline gone from `was` to `at`.
    void listpackex_place(hash_inner& h, const member_deadlines& d, std::string_view f, int64_t was, int64_t at);
    // A template hash's fields in Redis's template order: shorter names first, then by their bytes.
    static void template_order(hash_inner& h);
    // key_table_erasures when the tables were last settled; none yet, so the first command settles.
    uint64_t m_settled_at{~uint64_t{0}};
    // Where the sweep goes on, and the table layout it is a position in: a rebuild moves entries, and the sweep starts
    // over then.
    size_t   m_sweep_at{0};
    uint32_t m_sweep_epoch{0};

    // Eviction / Memory
    size_t m_max_memory = 0;
    // Payload: every stored string charged through stored_string(), plus the
    // LRU's own copies of the keys.
    size_t m_current_memory = 0;

    // Element counts for the collection types, where the number of keys is
    // O(1) from the maps and the number of members inside them is not.
    size_t m_list_elems = 0;
    size_t m_set_elems = 0;
    size_t m_hash_fields = 0;
    size_t m_zset_members = 0;
    eviction_policy m_eviction = evict_none;
    uint64_t m_evicted{0};
    lazy_switches m_lazy;
    uint64_t m_lazyfreed{0};
    // A value about to go under a lazyfree switch that is on, counted when Redis would have freed it in the background.
    void note_lazy(std::string_view key, bool on)
    {
        if (__builtin_expect(on, 0) && free_effort(key) > 64) ++m_lazyfreed;
    }
    // The eviction order, its links in the map's nodes; the value is unused.
    socketley::util::lru_index<char> m_lru;
    // The key a pin_source holds, which try_evict() skips as it skips `protect`.
    const std::string_view* m_pinned = nullptr;

    // Pub/Sub
    channel_map m_channels;
    channel_map m_patterns;
    // Each connection's own channels and patterns, so leaving them all costs what it holds, as in Redis, rather than a
    // walk of every channel on the server for every RESET and every close.
    using name_set = std::unordered_set<std::string, string_hash, string_equal>;
    std::unordered_map<int, name_set> m_fd_channels;
    std::unordered_map<int, name_set> m_fd_patterns;
    channel_map m_schannels;
    std::unordered_map<int, name_set> m_fd_schannels;
    channel_observer m_chan_observer{nullptr};
    void*            m_chan_observer_ctx{nullptr};
    // Where log_evictions() has try_evict() write its victims' names; last, so it moves no member a command reads.
    std::vector<std::string>* m_evict_log{nullptr};
    std::unordered_set<std::string, string_hash, string_equal> m_blessed;
    void (*m_on_new)(void*, std::string_view){nullptr};
    void* m_on_new_ctx{nullptr};
    size_t m_external_memory{0};
};
