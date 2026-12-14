#pragma once

// The ordered half of a sorted set, with a rank you can ask for.
//
// It was a std::set<pair<double,string>>, which has no order statistic, so
// ZRANK walked from the front: at fifty thousand members thirty-three times
// slower than Redis.  Then a skiplist carrying spans, Redis's structure, which
// made rank O(log n) -- and cost about 25 cache misses an insert at a million
// members, one for each node the walk lands on.
//
// Now a B+tree counted by subtree: a node of 64 keys is a few lines, so an
// insert walks four nodes where the skiplist landed on about 25.  Each inner
// node keeps how many entries each child holds, which is the rank.  A leaf
// holds the scores beside pointers to each member's block, so a search
// compares doubles and reads a name only on a tie; the member index maps a
// name to its block.

#include "../../shared/util/nh_hash.h"
#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <memory>
#include <new>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "pack_buf.h"

#if defined(__SSE2__)
#include <emmintrin.h>
#endif

class zskiplist
{
public:
    using value_type = std::pair<double, std::string>;

    // A small set is one sorted buffer of [tag][score][length][member][size]
    // and has no tree at all: what Redis spends on a five-member set is about
    // 150 bytes, and a vector of pairs was 40 bytes a member before its name.
    // Past SMALL_MAX members, or a member past SMALL_MAX_LEN bytes, it becomes
    // the tree for good.
    static constexpr size_t SMALL_MAX     = 128;
    static constexpr size_t SMALL_MAX_LEN = 64;
    // The packed form's limits as CONFIG SET zset-max-listpack-entries and -value give them, the length at most
    // SMALL_MAX_LEN; a set already packed keeps its form until it next grows, as a Redis listpack does.
    static inline std::atomic<uint32_t> pack_entries{SMALL_MAX};
    static inline std::atomic<uint32_t> pack_len{SMALL_MAX_LEN};
    static void set_pack_limit(bool entries, int64_t v)
    {
        const int64_t c = std::clamp<int64_t>(v, 0, entries ? INT32_MAX : static_cast<int64_t>(SMALL_MAX_LEN));
        (entries ? pack_entries : pack_len).store(static_cast<uint32_t>(c), std::memory_order_relaxed);
    }

    // What an iterator answers in either form: the score and a view of the name.
    using entry = std::pair<double, std::string_view>;

    zskiplist() noexcept { ::new (&m_pack) pack_buf(); }
    ~zskiplist() { destroy_all(); }

    zskiplist(const zskiplist& o) : zskiplist() { for (auto it = o.begin(); it != o.end(); ++it) insert(it->first, it->second); }
    zskiplist& operator=(const zskiplist& o)
    {
        if (this != &o) { clear(); for (auto it = o.begin(); it != o.end(); ++it) insert(it->first, it->second); }
        return *this;
    }
    zskiplist(zskiplist&& o) noexcept { steal(o); }
    zskiplist& operator=(zskiplist&& o) noexcept
    {
        if (this != &o) { destroy_all(); steal(o); }
        return *this;
    }

    bool big() const { return m_big_form; }

    // The big form now, as Redis converts a listpack for a ZADD that carries more pairs than it may hold.
    void widen() { if (!m_big_form) promote(); }
    static bool packs_count(size_t n) { return n <= pack_entries.load(std::memory_order_relaxed); }

    // A member's score: a walk of the pack while the set is small, the member
    // index once it is big.
    bool score_of(std::string_view member, double& out) const
    {
        if (big())
        {
            const size_t i = ix_locate(member, mhash(member));
            if (i == npos) return false;
            out = ix_block(ix()->slots[i])->score;
            return true;
        }
        for (size_t off = 0; off < m_pack.size(); off = next_off(off))
            if (member_at(off) == member) { out = score_at(off); return true; }
        return false;
    }

    // What ZSCAN walks while the set is big: the index's slots, each holding
    // one member or none, and an epoch that changes whenever they move.
    size_t   index_buckets() const { return big() ? ix()->cap : 0; }
    uint32_t index_epoch()   const { return big() ? ix()->epoch : 0; }
    bool index_entry(size_t b, entry& out) const
    {
        const uint64_t w = ix()->slots[b];
        if (w <= IX_TOMB) return false;
        const block* n = ix_block(w);
        out = { n->score, n->member() };
        return true;
    }

    static constexpr size_t npos = static_cast<size_t>(-1);

private:
    // A member of a big set: its score and its name's bytes after it, one block.
    struct block
    {
        double   score;
        uint32_t len;
        std::string_view member() const { return { reinterpret_cast<const char*>(this + 1), len }; }
    };
    static block* make_block(double score, std::string_view member)
    {
        void* mem = ::operator new(sizeof(block) + member.size());
        block* b = ::new (mem) block{ score, static_cast<uint32_t>(member.size()) };
        if (!member.empty())
            std::memcpy(b + 1, member.data(), member.size());
        return b;
    }
    static void free_block(block* b) { ::operator delete(static_cast<void*>(b)); }

    // 64 a node: a leaf's scores are eight lines a binary search touches three
    // of, and 32 or 128 measured no better (1,090 and 1,094-1,142 ns a ZADD).
    static constexpr int LEAF_MAX  = 64;
    static constexpr int INNER_MAX = 64;
    static constexpr int MAX_HEIGHT = 8;
    struct leaf
    {
        uint16_t n{0};
        leaf*    prev{nullptr};
        leaf*    next{nullptr};
        double   s[LEAF_MAX];
        block*   m[LEAF_MAX];
    };
    // Child i holds cnt[i] entries; key i (from 1) is the least key under child
    // i, and key 0 is never read.
    struct inner
    {
        uint16_t n{0};
        uint32_t cnt[INNER_MAX];
        double   s[INNER_MAX];
        block*   m[INNER_MAX];
        void*    kid[INNER_MAX];
    };

    // The member index of a big set: open addressing over one-word slots, each
    // a block's address with the top 16 bits of its name's hash above it -- the
    // slot key_table uses, keyed by the name the block already holds.
    struct member_index
    {
        uint64_t* slots{nullptr};
        size_t    cap{0};
        size_t    size{0};
        size_t    tombs{0};
        uint32_t  epoch{0};
        ~member_index() { std::free(slots); }
    };
    // Everything a big set has besides its members, one block.
    struct big_state
    {
        member_index ix;
        void*        root{nullptr};
        leaf*        first{nullptr};
        leaf*        last{nullptr};
        uint32_t     height{0};    // inner levels above the leaves
    };
    static constexpr uint64_t IX_EMPTY = 0;
    static constexpr uint64_t IX_TOMB  = 1;
    static constexpr uint64_t IX_ADDR  = (uint64_t{1} << 48) - 1;

    static uint64_t mhash(std::string_view m) { return socketley::nh_hash(m); }
    static block* ix_block(uint64_t w) { return reinterpret_cast<block*>(w & IX_ADDR); }
    member_index* ix() const { return &m_st->ix; }

    size_t ix_locate(std::string_view m, uint64_t h) const
    {
        const member_index* x = ix();
        if (x->size == 0) return npos;
        const size_t   mask = x->cap - 1;
        const uint64_t tag  = h & ~IX_ADDR;
        for (size_t i = h & mask;; i = (i + 1) & mask)
        {
            const uint64_t w = x->slots[i];
            if (w > IX_TOMB && (w & ~IX_ADDR) == tag && ix_block(w)->member() == m) return i;
            if (w == IX_EMPTY) return npos;
        }
    }

    void ix_rebuild(size_t cap)
    {
        member_index* x = ix();
        auto* fresh = static_cast<uint64_t*>(std::calloc(cap, sizeof(uint64_t)));
        if (!fresh) throw std::bad_alloc();
        for (size_t i = 0; i < x->cap; ++i)
        {
            const uint64_t w = x->slots[i];
            if (w <= IX_TOMB) continue;
            size_t j = mhash(ix_block(w)->member()) & (cap - 1);
            while (fresh[j] != IX_EMPTY) j = (j + 1) & (cap - 1);
            fresh[j] = w;
        }
        std::free(x->slots);
        x->slots = fresh;
        x->cap   = cap;
        x->tombs = 0;
        ++x->epoch;
    }

    // key_table's rule: live and dead slots under three quarters, and at
    // most half full after a rebuild.
    static bool ix_room(size_t cap, size_t size, size_t tombs)
    {
        return cap != 0 && (size + tombs + 1) * 4 <= cap * 3;
    }
    static size_t ix_cap_after_insert(size_t cap, size_t size, size_t tombs)
    {
        if (ix_room(cap, size, tombs)) return cap;
        size_t want = 8;
        while (want < (size + 1) * 2) want <<= 1;
        return want < cap ? cap : want;
    }

    void ix_insert(block* n)
    {
        member_index* x = ix();
        if (!ix_room(x->cap, x->size, x->tombs))
            ix_rebuild(ix_cap_after_insert(x->cap, x->size, x->tombs));
        if (reinterpret_cast<uint64_t>(n) & ~IX_ADDR) std::abort();   // see key_table's make_entry
        const uint64_t h = mhash(n->member());
        const size_t mask = x->cap - 1;
        size_t i = h & mask;
        while (x->slots[i] > IX_TOMB) i = (i + 1) & mask;
        if (x->slots[i] == IX_TOMB) --x->tombs;
        x->slots[i] = (h & ~IX_ADDR) | reinterpret_cast<uint64_t>(n);
        ++x->size;
    }

    void ix_erase(std::string_view m)
    {
        member_index* x = ix();
        const size_t i = ix_locate(m, mhash(m));
        if (i == npos) return;
        --x->size;
        const size_t mask = x->cap - 1;
        // As key_table::vacate: a tombstone only where a probe may pass it.
        if (x->slots[(i + 1) & mask] == IX_EMPTY)
        {
            x->slots[i] = IX_EMPTY;
            for (size_t j = (i - 1) & mask; x->slots[j] == IX_TOMB; j = (j - 1) & mask)
            {
                x->slots[j] = IX_EMPTY;
                --x->tombs;
            }
        }
        else
        {
            x->slots[i] = IX_TOMB;
            ++x->tombs;
        }
    }

public:
    class const_iterator
    {
    public:
        using value_type        = entry;
        using reference         = entry;
        using difference_type   = std::ptrdiff_t;
        using iterator_category = std::bidirectional_iterator_tag;
        struct arrow { entry e; const entry* operator->() const { return &e; } };
        using pointer           = arrow;

        const_iterator() = default;
        const_iterator(const leaf* l, uint32_t i, const zskiplist* owner) : m_leaf(l), m_owner(owner), m_i(i) {}
        const_iterator(size_t i, size_t off, const zskiplist* owner) : m_owner(owner), m_i(i), m_off(off) {}

        entry operator*() const
        {
            if (m_owner->big()) return { m_leaf->s[m_i], m_leaf->m[m_i]->member() };
            return { m_owner->score_at(m_off), m_owner->member_at(m_off) };
        }
        arrow operator->() const { return { **this }; }
        const_iterator& operator++()
        {
            if (m_owner->big())
            {
                if (++m_i == m_leaf->n) { m_leaf = m_leaf->next; m_i = 0; }
            }
            else { m_off = m_owner->next_off(m_off); ++m_i; }
            return *this;
        }
        const_iterator  operator++(int) { const_iterator t = *this; ++*this; return t; }
        // Decrementing end() is what `std::prev(order.end())` did, so the last
        // entry has to be reachable from a null leaf; that is why the iterator
        // carries its set.
        const_iterator& operator--()
        {
            if (!m_owner->big()) { m_off = m_owner->prev_off(m_off); --m_i; return *this; }
            if (!m_leaf) { m_leaf = m_owner->m_st->last; m_i = m_leaf->n - 1u; }
            else if (m_i == 0) { m_leaf = m_leaf->prev; m_i = m_leaf->n - 1u; }
            else --m_i;
            return *this;
        }
        const_iterator  operator--(int) { const_iterator t = *this; --*this; return t; }
        bool operator==(const const_iterator& o) const
        {
            return (m_owner && !m_owner->big()) ? m_i == o.m_i : (m_leaf == o.m_leaf && m_i == o.m_i);
        }
        bool operator!=(const const_iterator& o) const { return !(*this == o); }

    private:
        const leaf*      m_leaf{nullptr};
        const zskiplist* m_owner{nullptr};
        size_t           m_i{0};     // small: position; big: place in the leaf
        size_t           m_off{0};   // small: byte offset of that position
        friend class zskiplist;
    };

    using iterator = const_iterator;

    const_iterator begin() const
    {
        if (!big()) return const_iterator(size_t{0}, size_t{0}, this);
        return m_count ? const_iterator(m_st->first, 0, this) : end();
    }
    const_iterator end() const
    {
        return big() ? const_iterator(static_cast<const leaf*>(nullptr), 0, this)
                     : const_iterator(size_t{m_count}, m_pack.size(), this);
    }
    const_iterator last() const
    {
        if (empty()) return end();
        return big() ? const_iterator(m_st->last, m_st->last->n - 1u, this)
                     : const_iterator(size_t{m_count - 1}, prev_off(m_pack.size()), this);
    }

    size_t size()  const { return m_count; }
    bool   empty() const { return size() == 0; }

    // A big set's first leaf and the block of its state, index included.
    static constexpr size_t head_bytes  = sizeof(leaf);
    static constexpr size_t index_bytes = sizeof(big_state);

    // What the set's own blocks are: its packed buffer, or its state, first
    // leaf and the index's slots, beside the members they hold.
    struct footprint
    {
        size_t n{0};
        size_t pack_size{0};
        size_t pack_heap{0};      // the packed buffer's heap block
        size_t index_slots{0};    // 0 while small
        bool   big{false};
    };
    footprint now() const
    {
        if (big()) return { m_count, 0, 0, ix()->cap, true };
        return { m_count, m_pack.size(), m_pack.heap_capacity(), 0, false };
    }
    // After a member of `len` bytes that is not there yet goes in at `score`.
    footprint after_insert(double score, size_t len) const
    {
        if (big()) return { m_count + 1, 0, 0, ix_cap_after_insert(ix()->cap, ix()->size, ix()->tombs), true };
        if (packs(len))
        {
            const size_t e = 3 + score_width(score_tag(score)) + len;
            return { m_count + 1, m_pack.size() + e, m_pack.heap_part(m_pack.capacity_for(e)), 0, false };
        }
        // promote() puts every member into an empty index, and then this one.
        size_t cap = 0;
        for (size_t s = 0; s <= m_count; ++s) cap = ix_cap_after_insert(cap, s, 0);
        return { m_count + 1, 0, 0, cap, true };
    }

    // Back to small and empty, tree and all.
    void clear()
    {
        destroy_all();
        ::new (&m_pack) pack_buf();
        m_big_form = false;
        m_count = 0;
    }

    // Named emplace because that is what zset_inner and the tests say.
    void emplace(double score, std::string_view member) { insert(score, member); }

    // A member not in the set yet.
    void insert(double score, std::string_view member)
    {
        if (!big())
        {
            if (packs(member.size()))
            {
                small_insert(small_lower(score, member).second, score, member);
                return;
            }
            promote();
        }
        insert_big(score, member);
    }

    size_t erase(const value_type& v) { return erase(v.first, v.second); }

    size_t erase(double score, std::string_view member)
    {
        if (!big())
        {
            const size_t off = small_lower(score, member).second;
            if (off == m_pack.size() || score_at(off) != score || member_at(off) != member)
                return 0;
            m_pack.erase(off, next_off(off) - off);
            --m_count;
            return 1;
        }
        block* const b = tree_erase(score, member);
        if (!b) return 0;
        ix_erase(b->member());
        free_block(b);
        --m_count;
        return 1;
    }

    // A member moved from `old` to `score`.  A move that keeps its place among
    // its leaf's neighbours is written in place; any other goes in at its new
    // place first, which may allocate and then throws with nothing changed, and
    // out of its old one after, which never allocates: a refused allocation
    // leaves the member where it was and never loses it.
    bool rescore(double old, std::string_view member, double score)
    {
        if (!big())
        {
            const size_t off = small_lower(old, member).second;
            if (off == m_pack.size() || score_at(off) != old || member_at(off) != member)
                return false;
            // The name may be a view of the entry about to go.
            char name[SMALL_MAX_LEN];
            const std::string_view m(name, member.size());
            std::memcpy(name, member.data(), member.size());
            m_pack.erase(off, next_off(off) - off);
            --m_count;
            small_insert(small_lower(score, m).second, score, m);
            return true;
        }
        const size_t slot = ix_locate(member, mhash(member));
        if (slot == npos) return false;
        block* const b = ix_block(ix()->slots[slot]);
        if (b->score != old) return false;
        const std::string_view m = b->member();
        step path[MAX_HEIGHT];
        leaf* lf = find_leaf(old, m, path);
        const int i = leaf_lower(lf, old, m);
        // An equal score keeps its place; only its sign may change, as -0 for 0.
        if (score == old)
        {
            lf->s[i] = score;
            b->score = score;
            return true;
        }
        // Neither the first nor the last of its leaf, so no key above names it and no neighbour lives elsewhere.
        if (i > 0 && i + 1 < lf->n && key_less(lf->s[i - 1], lf->m[i - 1]->member(), score, m) &&
            key_less(score, m, lf->s[i + 1], lf->m[i + 1]->member()))
        {
            lf->s[i] = score;
            b->score = score;
            return true;
        }
        // The way down to the old place holds unless the insert split a node; in its own leaf it may have shifted.
        if (tree_insert(score, b)) lf = find_leaf(old, m, path);
        erase_at(path, lf, leaf_lower(lf, old, m));
        b->score = score;
        return true;
    }

    // 0-based; the counts crossed on the way down are the rank.  npos when the
    // member is not there.
    size_t rank(double score, std::string_view member) const
    {
        if (!big())
        {
            const auto [i, off] = small_lower(score, member);
            if (off == m_pack.size() || score_at(off) != score || member_at(off) != member)
                return npos;
            return i;
        }
        size_t r = 0;
        const void* nd = m_st->root;
        for (uint32_t h = m_st->height; h > 0; --h)
        {
            const inner* x = static_cast<const inner*>(nd);
            const int ci = route(x, score, member);
            for (int k = 0; k < ci; ++k) r += x->cnt[k];
            nd = x->kid[ci];
        }
        const leaf* lf = static_cast<const leaf*>(nd);
        const int i = leaf_lower(lf, score, member);
        if (i < lf->n && lf->s[i] == score && lf->m[i]->member() == member)
            return r + static_cast<size_t>(i);
        return npos;
    }

    // The 0-based rank of the first entry not ordered before (score, member), size() when there is none.
    size_t lower_rank(double score, std::string_view member) const
    {
        if (!big()) return small_lower(score, member).first;
        size_t r = 0;
        const void* nd = m_st->root;
        for (uint32_t h = m_st->height; h > 0; --h)
        {
            const inner* x = static_cast<const inner*>(nd);
            const int ci = route(x, score, member);
            for (int k = 0; k < ci; ++k) r += x->cnt[k];
            nd = x->kid[ci];
        }
        return r + static_cast<size_t>(leaf_lower(static_cast<const leaf*>(nd), score, member));
    }

    // The entry at a 0-based index, end() past the last.
    const_iterator at(size_t index) const
    {
        if (index >= size()) return end();
        if (!big())
        {
            // From whichever end is nearer: ZREVRANGE asks for the last
            // member first, and walking to it from the front made a reverse
            // read of the whole set cost two passes over it (1.26x Redis
            // where the forward read was 2.07x).
            if (index >= m_count / 2)
            {
                size_t off = m_pack.size();
                for (size_t k = m_count; k > index; --k) off = prev_off(off);
                return const_iterator(index, off, this);
            }
            size_t off = 0;
            for (size_t k = 0; k < index; ++k) off = next_off(off);
            return const_iterator(index, off, this);
        }
        const void* nd = m_st->root;
        for (uint32_t h = m_st->height; h > 0; --h)
        {
            const inner* x = static_cast<const inner*>(nd);
            int k = 0;
            while (k + 1 < x->n && index >= x->cnt[k]) index -= x->cnt[k++];
            nd = x->kid[k];
        }
        return const_iterator(static_cast<const leaf*>(nd), static_cast<uint32_t>(index), this);
    }

    // First entry with a score at or past `min`, honouring exclusivity, in O(log n).
    const_iterator lower_bound_score(double min, bool inclusive) const
    {
        const auto past = [&](double s) { return inclusive ? s < min : s <= min; };
        if (!big())
        {
            size_t i = 0, off = 0;
            for (; off < m_pack.size(); off = next_off(off), ++i)
                if (!past(score_at(off))) break;
            return const_iterator(i, off, this);
        }
        // Exclusive is the first score past `min`, as Upper finds it.
        const auto bound = [&](const double* s, int lo, int hi)
        { return inclusive ? score_bound<false>(s, lo, hi, min) : score_bound<true>(s, lo, hi, min); };
        const void* nd = m_st->root;
        for (uint32_t h = m_st->height; h > 0; --h)
        {
            const inner* x = static_cast<const inner*>(nd);
            nd = x->kid[bound(x->s, 1, x->n) - 1];
        }
        const leaf* lf = static_cast<const leaf*>(nd);
        const int lo = bound(lf->s, 0, lf->n);
        if (lo < lf->n) return const_iterator(lf, static_cast<uint32_t>(lo), this);
        return lf->next ? const_iterator(lf->next, 0, this) : end();
    }

private:
    // Ordered by score, then by member: the reason two members with one score
    // stay apart and stay stable.
    static bool key_less(double s1, std::string_view m1, double s2, std::string_view m2)
    {
        if (s1 != s2) return s1 < s2;
        return m1 < m2;
    }
    // The first place in s[lo, hi) whose score is not below `key`, or with
    // Upper not at or below it: halves chosen by a move, not a branch, since
    // random scores make each step a coin toss the predictor loses.
    template <bool Upper>
    static int score_bound(const double* s, int lo, int hi, double key)
    {
        // Whole blocks of eight below the key by their last score, every load
        // independent, then the one block it falls in, two scores a compare.
        int b = lo;
        for (int i = lo + 7; i < hi; i += 8)
            b += (Upper ? s[i] <= key : s[i] < key) ? 8 : 0;
        const int e = std::min(hi, b + 8);
        int c = 0, i = b;
#if defined(__SSE2__)
        const __m128d k = _mm_set1_pd(key);
        for (; i + 2 <= e; i += 2)
        {
            const __m128d v = _mm_loadu_pd(s + i);
            c += __builtin_popcount(static_cast<unsigned>(_mm_movemask_pd(Upper ? _mm_cmple_pd(v, k) : _mm_cmplt_pd(v, k))));
        }
#endif
        for (; i < e; ++i) c += (Upper ? s[i] <= key : s[i] < key) ? 1 : 0;
        return b + c;
    }
    // The first place in a leaf not ordered before (s, m); a name is read only among equal scores.
    static int leaf_lower(const leaf* x, double s, std::string_view m)
    {
        int lo = score_bound<false>(x->s, 0, x->n, s);
        if (lo == x->n || x->s[lo] != s) return lo;
        int hi = score_bound<true>(x->s, lo, x->n, s);
        while (lo < hi)
        {
            const int mid = (lo + hi) >> 1;
            if (x->m[mid]->member() < m) lo = mid + 1;
            else hi = mid;
        }
        return lo;
    }
    // The child of an inner node whose keys (s, m) belongs among: the one
    // before the first key past it.
    static int route(const inner* x, double s, std::string_view m)
    {
        int lo = score_bound<false>(x->s, 1, x->n, s);
        if (lo == x->n || x->s[lo] != s) return lo - 1;
        int hi = score_bound<true>(x->s, lo, x->n, s);
        while (lo < hi)
        {
            const int mid = (lo + hi) >> 1;
            if (m < x->m[mid]->member()) hi = mid;
            else lo = mid + 1;
        }
        return lo - 1;
    }

    struct step { inner* x; int ci; };

    // The leaf (s, m) belongs in, with the way down in `path` (root first) when asked.
    leaf* find_leaf(double s, std::string_view m, step* path) const
    {
        void* nd = m_st->root;
        for (uint32_t h = 0; h < m_st->height; ++h)
        {
            inner* x = static_cast<inner*>(nd);
            const int ci = route(x, s, m);
            if (path) path[h] = { x, ci };
            nd = x->kid[ci];
        }
        return static_cast<leaf*>(nd);
    }

    // Room in the index for one more member.
    void grow_index()
    {
        member_index* x = ix();
        if (!ix_room(x->cap, x->size, x->tombs))
            ix_rebuild(ix_cap_after_insert(x->cap, x->size, x->tombs));
    }

    void insert_big(double score, std::string_view member)
    {
        // The index grows and the block is made before the tree changes, so a refused allocation leaves it whole.
        grow_index();
        block* const b = make_block(score, member);
        try { tree_insert(score, b); }
        catch (...) { free_block(b); throw; }
        ix_insert(b);
        ++m_count;
    }

    // Nodes a split takes, all made before the tree is touched.
    struct spare
    {
        leaf*  lf{nullptr};
        inner* in[MAX_HEIGHT + 1]{};
        int    n_in{0};
        ~spare()
        {
            delete lf;
            for (int i = 0; i < n_in; ++i) delete in[i];
        }
        inner* take_inner() { inner* x = in[--n_in]; in[n_in] = nullptr; return x; }
    };

    // (s, b) into the tree, true when a node split; throws std::bad_alloc with the tree as it was.
    bool tree_insert(double s, block* b)
    {
        big_state* st = m_st;
        step path[MAX_HEIGHT];
        const std::string_view m = b->member();
        leaf* lf = find_leaf(s, m, path);
        const int i = leaf_lower(lf, s, m);
        const int height = static_cast<int>(st->height);

        spare sp;
        if (lf->n == LEAF_MAX)
        {
            sp.lf = new leaf;
            int full = 0;
            while (full < height && path[height - 1 - full].x->n == INNER_MAX) ++full;
            const int inners = full + (full == height ? 1 : 0);
            if (height + (full == height ? 1 : 0) > MAX_HEIGHT) throw std::bad_alloc();
            for (int k = 0; k < inners; ++k) { sp.in[k] = new inner; sp.n_in = k + 1; }
        }

        for (int h = 0; h < height; ++h) ++path[h].x->cnt[path[h].ci];
        if (lf->n < LEAF_MAX)
        {
            leaf_put(lf, i, s, b);
            return false;
        }

        // The leaf splits: in order at either end of the set fills it whole, so a sorted load leaves no half leaves.
        leaf* r = sp.lf;
        sp.lf = nullptr;
        int keep = LEAF_MAX / 2;
        if (i == LEAF_MAX && !lf->next) keep = LEAF_MAX;
        else if (i == 0 && !lf->prev) keep = 0;
        r->n = static_cast<uint16_t>(LEAF_MAX - keep);
        std::memcpy(r->s, lf->s + keep, sizeof(double) * r->n);
        std::memcpy(r->m, lf->m + keep, sizeof(block*) * r->n);
        lf->n = static_cast<uint16_t>(keep);
        r->next = lf->next;
        r->prev = lf;
        (lf->next ? lf->next->prev : st->last) = r;
        lf->next = r;
        // keep == 0 leaves the new key alone in the left leaf, the leftmost, which no key above names.
        if (i < keep || keep == 0) leaf_put(lf, i, s, b);
        else leaf_put(r, i - keep, s, b);

        // Up the path: the right half's least key and its count go into the parent, which may split in turn.
        void*    right     = r;
        double   right_s   = r->s[0];
        block*   right_m   = r->m[0];
        uint32_t right_cnt = r->n;
        uint32_t left_cnt  = lf->n;
        for (int h = height - 1; h >= 0; --h)
        {
            inner* x = path[h].x;
            const int at = path[h].ci + 1;
            x->cnt[at - 1] = left_cnt;
            if (x->n < INNER_MAX)
            {
                inner_put(x, at, right_s, right_m, right, right_cnt);
                return true;
            }
            inner* xr = sp.take_inner();
            const int half = INNER_MAX / 2;
            xr->n = static_cast<uint16_t>(INNER_MAX - half);
            std::memcpy(xr->cnt, x->cnt + half, sizeof(uint32_t) * xr->n);
            std::memcpy(xr->s, x->s + half, sizeof(double) * xr->n);
            std::memcpy(xr->m, x->m + half, sizeof(block*) * xr->n);
            std::memcpy(xr->kid, x->kid + half, sizeof(void*) * xr->n);
            x->n = static_cast<uint16_t>(half);
            if (at <= half) inner_put(x, at, right_s, right_m, right, right_cnt);
            else inner_put(xr, at - half, right_s, right_m, right, right_cnt);
            right = xr;
            right_s = xr->s[0];
            right_m = xr->m[0];
            right_cnt = left_cnt = 0;
            for (int k = 0; k < xr->n; ++k) right_cnt += xr->cnt[k];
            for (int k = 0; k < x->n; ++k) left_cnt += x->cnt[k];
        }
        // The root split: a new root over the two halves.
        inner* root = sp.take_inner();
        root->n = 2;
        root->kid[0] = st->root;
        root->cnt[0] = left_cnt;
        root->s[0] = 0.0;
        root->m[0] = nullptr;
        root->kid[1] = right;
        root->cnt[1] = right_cnt;
        root->s[1] = right_s;
        root->m[1] = right_m;
        st->root = root;
        ++st->height;
        return true;
    }

    static void leaf_put(leaf* x, int i, double s, block* b)
    {
        std::memmove(x->s + i + 1, x->s + i, sizeof(double) * static_cast<size_t>(x->n - i));
        std::memmove(x->m + i + 1, x->m + i, sizeof(block*) * static_cast<size_t>(x->n - i));
        x->s[i] = s;
        x->m[i] = b;
        ++x->n;
    }
    static void inner_put(inner* x, int i, double s, block* b, void* kid, uint32_t cnt)
    {
        const size_t k = static_cast<size_t>(x->n - i);
        std::memmove(x->cnt + i + 1, x->cnt + i, sizeof(uint32_t) * k);
        std::memmove(x->s + i + 1, x->s + i, sizeof(double) * k);
        std::memmove(x->m + i + 1, x->m + i, sizeof(block*) * k);
        std::memmove(x->kid + i + 1, x->kid + i, sizeof(void*) * k);
        x->cnt[i] = cnt;
        x->s[i] = s;
        x->m[i] = b;
        x->kid[i] = kid;
        ++x->n;
    }
    static void inner_drop(inner* x, int i)
    {
        const size_t k = static_cast<size_t>(x->n - i - 1);
        std::memmove(x->cnt + i, x->cnt + i + 1, sizeof(uint32_t) * k);
        std::memmove(x->s + i, x->s + i + 1, sizeof(double) * k);
        std::memmove(x->m + i, x->m + i + 1, sizeof(block*) * k);
        std::memmove(x->kid + i, x->kid + i + 1, sizeof(void*) * k);
        --x->n;
    }

    // Where the subtree at path level `h` (its node path[h].x's child, or the
    // leaf below the last) now starts: the key above it that names it.
    static void name_least(step* path, int h, double s, block* b)
    {
        for (; h >= 0; --h)
            if (path[h].ci > 0)
            {
                path[h].x->s[path[h].ci] = s;
                path[h].x->m[path[h].ci] = b;
                return;
            }
    }

    // (s, m) out of the tree, its block answered and not freed; null when it is not there.  Never allocates.
    block* tree_erase(double s, std::string_view m)
    {
        step path[MAX_HEIGHT];
        leaf* lf = find_leaf(s, m, path);
        const int i = leaf_lower(lf, s, m);
        if (i >= lf->n || lf->s[i] != s || lf->m[i]->member() != m) return nullptr;
        return erase_at(path, lf, i);
    }

    // The entry at place i of lf, reached by `path`, out of the tree; its block answered.  Never allocates.
    block* erase_at(step* path, leaf* lf, int i)
    {
        block* const b = lf->m[i];
        const int height = static_cast<int>(m_st->height);
        std::memmove(lf->s + i, lf->s + i + 1, sizeof(double) * static_cast<size_t>(lf->n - i - 1));
        std::memmove(lf->m + i, lf->m + i + 1, sizeof(block*) * static_cast<size_t>(lf->n - i - 1));
        --lf->n;
        for (int h = 0; h < height; ++h) --path[h].x->cnt[path[h].ci];
        if (i == 0 && lf->n > 0) name_least(path, height - 1, lf->s[0], lf->m[0]);
        if (height > 0 && lf->n < LEAF_MAX / 4) rebalance_leaf(path, height);
        return b;
    }

    // A leaf under a quarter full joins its neighbour, or takes from it what
    // evens the two.  A join stays under full, so no node a later move goes
    // into becomes full by it.
    void rebalance_leaf(step* path, int height)
    {
        big_state* st = m_st;
        inner* p = path[height - 1].x;
        const int ci = path[height - 1].ci;
        if (p->n < 2) return;
        const int j = ci > 0 ? ci : 1;    // the right one of the pair
        leaf* a = static_cast<leaf*>(p->kid[j - 1]);
        leaf* b = static_cast<leaf*>(p->kid[j]);
        const bool a_was_empty = a->n == 0;
        if (a->n + b->n < LEAF_MAX)
        {
            std::memcpy(a->s + a->n, b->s, sizeof(double) * b->n);
            std::memcpy(a->m + a->n, b->m, sizeof(block*) * b->n);
            a->n = static_cast<uint16_t>(a->n + b->n);
            a->next = b->next;
            (b->next ? b->next->prev : st->last) = a;
            delete b;
            p->cnt[j - 1] = a->n;
            inner_drop(p, j);
        }
        else
        {
            const int total = a->n + b->n, want = total / 2;
            if (a->n < want)
            {
                const int k = want - a->n;
                std::memcpy(a->s + a->n, b->s, sizeof(double) * static_cast<size_t>(k));
                std::memcpy(a->m + a->n, b->m, sizeof(block*) * static_cast<size_t>(k));
                std::memmove(b->s, b->s + k, sizeof(double) * static_cast<size_t>(b->n - k));
                std::memmove(b->m, b->m + k, sizeof(block*) * static_cast<size_t>(b->n - k));
                a->n = static_cast<uint16_t>(want);
                b->n = static_cast<uint16_t>(total - want);
            }
            else
            {
                const int k = a->n - want;
                std::memmove(b->s + k, b->s, sizeof(double) * b->n);
                std::memmove(b->m + k, b->m, sizeof(block*) * b->n);
                std::memcpy(b->s, a->s + want, sizeof(double) * static_cast<size_t>(k));
                std::memcpy(b->m, a->m + want, sizeof(block*) * static_cast<size_t>(k));
                a->n = static_cast<uint16_t>(want);
                b->n = static_cast<uint16_t>(total - want);
            }
            p->cnt[j - 1] = a->n;
            p->cnt[j] = b->n;
            p->s[j] = b->s[0];
            p->m[j] = b->m[0];
        }
        // An emptied left leaf starts at what it took, and the key naming it lives further up.
        if (a_was_empty && a->n > 0 && j - 1 == 0) name_least(path, height - 2, a->s[0], a->m[0]);
        rebalance_inner(path, height - 1);
    }

    // The inner node at path level h, after it lost a child.
    void rebalance_inner(step* path, int h)
    {
        big_state* st = m_st;
        inner* x = path[h].x;
        if (h == 0)
        {
            // A root with one child gives way to it.
            while (st->height > 0 && static_cast<inner*>(st->root)->n == 1)
            {
                inner* r = static_cast<inner*>(st->root);
                st->root = r->kid[0];
                delete r;
                --st->height;
            }
            return;
        }
        if (x->n >= INNER_MAX / 4) return;
        inner* p = path[h - 1].x;
        const int ci = path[h - 1].ci;
        if (p->n < 2) { rebalance_inner(path, h - 1); return; }
        const int j = ci > 0 ? ci : 1;
        inner* a = static_cast<inner*>(p->kid[j - 1]);
        inner* b = static_cast<inner*>(p->kid[j]);
        if (a->n + b->n < INNER_MAX)
        {
            // b's first child is named by the key above b, which comes down.
            const int at = a->n;
            std::memcpy(a->cnt + at, b->cnt, sizeof(uint32_t) * b->n);
            std::memcpy(a->s + at, b->s, sizeof(double) * b->n);
            std::memcpy(a->m + at, b->m, sizeof(block*) * b->n);
            std::memcpy(a->kid + at, b->kid, sizeof(void*) * b->n);
            a->s[at] = p->s[j];
            a->m[at] = p->m[j];
            a->n = static_cast<uint16_t>(a->n + b->n);
            p->cnt[j - 1] += p->cnt[j];
            delete b;
            inner_drop(p, j);
            rebalance_inner(path, h - 1);
            return;
        }
        // Even them through the parent: the key above b turns into b's old first child's, and back.
        const int total = a->n + b->n, want = total / 2;
        b->s[0] = p->s[j];
        b->m[0] = p->m[j];
        uint32_t moved = 0;
        if (a->n < want)
        {
            const int k = want - a->n;
            std::memcpy(a->cnt + a->n, b->cnt, sizeof(uint32_t) * static_cast<size_t>(k));
            std::memcpy(a->s + a->n, b->s, sizeof(double) * static_cast<size_t>(k));
            std::memcpy(a->m + a->n, b->m, sizeof(block*) * static_cast<size_t>(k));
            std::memcpy(a->kid + a->n, b->kid, sizeof(void*) * static_cast<size_t>(k));
            for (int q = 0; q < k; ++q) moved += b->cnt[q];
            std::memmove(b->cnt, b->cnt + k, sizeof(uint32_t) * static_cast<size_t>(b->n - k));
            std::memmove(b->s, b->s + k, sizeof(double) * static_cast<size_t>(b->n - k));
            std::memmove(b->m, b->m + k, sizeof(block*) * static_cast<size_t>(b->n - k));
            std::memmove(b->kid, b->kid + k, sizeof(void*) * static_cast<size_t>(b->n - k));
            a->n = static_cast<uint16_t>(want);
            b->n = static_cast<uint16_t>(total - want);
            p->cnt[j - 1] += moved;
            p->cnt[j] -= moved;
        }
        else
        {
            const int k = a->n - want;
            std::memmove(b->cnt + k, b->cnt, sizeof(uint32_t) * b->n);
            std::memmove(b->s + k, b->s, sizeof(double) * b->n);
            std::memmove(b->m + k, b->m, sizeof(block*) * b->n);
            std::memmove(b->kid + k, b->kid, sizeof(void*) * b->n);
            std::memcpy(b->cnt, a->cnt + want, sizeof(uint32_t) * static_cast<size_t>(k));
            std::memcpy(b->s, a->s + want, sizeof(double) * static_cast<size_t>(k));
            std::memcpy(b->m, a->m + want, sizeof(block*) * static_cast<size_t>(k));
            std::memcpy(b->kid, a->kid + want, sizeof(void*) * static_cast<size_t>(k));
            for (int q = 0; q < k; ++q) moved += b->cnt[q];
            a->n = static_cast<uint16_t>(want);
            b->n = static_cast<uint16_t>(total - want);
            p->cnt[j - 1] -= moved;
            p->cnt[j] += moved;
        }
        p->s[j] = b->s[0];
        p->m[j] = b->m[0];
    }

    // ─── The packed form, per member: [tag][score][length][member][size].
    //     A whole-number score that fits an int8, int16 or int32 is stored as
    //     one, 1, 2 or 4 bytes, and anything else as the 8-byte double -- the
    //     tag is log2 of the width.  Redis's listpack does the same, and five
    //     members scored 0-4 went from 85 bytes to 55, a 96-byte malloc chunk
    //     to a 64.  The last byte is the entry's whole size, so a walk back
    //     reads it as a walk forward reads the tag. ───

    static unsigned char score_tag(double s)
    {
        // -0.0 compares equal to 0 and would come back as +0; it stays a double.
        if (!(s >= -2147483648.0 && s <= 2147483647.0) || s != static_cast<double>(static_cast<int32_t>(s)) ||
            (s == 0.0 && std::signbit(s)))
            return 3;
        const int32_t v = static_cast<int32_t>(s);
        if (v >= INT8_MIN && v <= INT8_MAX)   return 0;
        if (v >= INT16_MIN && v <= INT16_MAX) return 1;
        return 2;
    }
    static size_t score_width(unsigned char tag) { return size_t{1} << tag; }

    static double decode_score(const char* p, unsigned char tag)
    {
        switch (tag)
        {
            case 0: return static_cast<int8_t>(p[0]);
            case 1: { int16_t v; std::memcpy(&v, p, 2); return v; }
            case 2: { int32_t v; std::memcpy(&v, p, 4); return v; }
            default: { double d; std::memcpy(&d, p, 8); return d; }
        }
    }

    // Whether a member of `len` bytes joins the packed form.
    bool packs(size_t len) const
    {
        return m_count < pack_entries.load(std::memory_order_relaxed) && len <= pack_len.load(std::memory_order_relaxed);
    }

    unsigned char tag_at(size_t off) const { return static_cast<unsigned char>(m_pack[off]); }
    double score_at(size_t off) const { return decode_score(m_pack.data() + off + 1, tag_at(off)); }
    size_t len_off(size_t off) const { return off + 1 + score_width(tag_at(off)); }
    size_t mlen_at(size_t off) const { return static_cast<unsigned char>(m_pack[len_off(off)]); }
    std::string_view member_at(size_t off) const { return { m_pack.data() + len_off(off) + 1, mlen_at(off) }; }
    size_t next_off(size_t off) const { return len_off(off) + 2 + mlen_at(off); }
    size_t prev_off(size_t end) const { return end - static_cast<unsigned char>(m_pack[end - 1]); }

    // The first entry not ordered before (score, member): its position and
    // offset, the pack's end when there is none.
    std::pair<size_t, size_t> small_lower(double score, std::string_view member) const
    {
        size_t i = 0, off = 0;
        for (; off < m_pack.size(); off = next_off(off), ++i)
        {
            const double sc = score_at(off);
            if (sc != score ? !(sc < score) : !(member_at(off) < member)) break;
        }
        return { i, off };
    }

    void small_insert(size_t off, double score, std::string_view member)
    {
        char e[1 + 8 + 1 + SMALL_MAX_LEN + 1];
        const unsigned char tag = score_tag(score);
        e[0] = static_cast<char>(tag);
        switch (tag)
        {
            case 0: e[1] = static_cast<char>(static_cast<int8_t>(score)); break;
            case 1: { const int16_t v = static_cast<int16_t>(score); std::memcpy(e + 1, &v, 2); break; }
            case 2: { const int32_t v = static_cast<int32_t>(score); std::memcpy(e + 1, &v, 4); break; }
            default: std::memcpy(e + 1, &score, 8); break;
        }
        size_t n = 1 + score_width(tag);
        e[n++] = static_cast<char>(member.size());
        std::memcpy(e + n, member.data(), member.size());
        n += member.size();
        e[n] = static_cast<char>(n + 1);
        m_pack.insert(off, e, n + 1);
        ++m_count;
    }

    // The packed members, in order, into a tree of one leaf.
    void promote()
    {
        // Read out through the helpers while the pack is still the member.
        std::vector<value_type> items;
        items.reserve(m_count);
        for (size_t off = 0; off < m_pack.size(); off = next_off(off))
            items.emplace_back(score_at(off), std::string(member_at(off)));
        auto st = std::make_unique<big_state>();
        leaf* const lf = new leaf;
        st->root = st->first = st->last = lf;
        m_pack.~pack_buf();
        m_st = st.release();
        m_count = 0;
        m_big_form = true;
        for (auto& [sc, member] : items)
            insert_big(sc, member);
    }

    static void free_nodes(void* nd, uint32_t h) noexcept
    {
        if (h == 0)
        {
            leaf* lf = static_cast<leaf*>(nd);
            for (int i = 0; i < lf->n; ++i) free_block(lf->m[i]);
            delete lf;
            return;
        }
        inner* x = static_cast<inner*>(nd);
        for (int i = 0; i < x->n; ++i) free_nodes(x->kid[i], h - 1);
        delete x;
    }

    // Everything this holds, leaving neither form alive.
    void destroy_all() noexcept
    {
        if (!big()) { m_pack.~pack_buf(); return; }
        free_nodes(m_st->root, m_st->height);
        delete m_st;
    }

    // Into a zskiplist holding neither form, leaving `o` small and empty.
    void steal(zskiplist& o) noexcept
    {
        if (o.big())
        {
            m_st = o.m_st;
            ::new (&o.m_pack) pack_buf();
        }
        else
            ::new (&m_pack) pack_buf(std::move(o.m_pack));
        m_count = o.m_count;
        m_big_form = o.m_big_form;
        o.m_count = 0;
        o.m_big_form = false;
    }

    // A small set is its pack and a big one its state, never both, so the two share their bytes.
    union
    {
        pack_buf   m_pack;
        big_state* m_st;
    };
    uint32_t m_count{0};         // members, in either form
    bool     m_big_form{false};
};
