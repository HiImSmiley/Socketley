#pragma once
// The cache's keyspace table: string keys to V, open-addressed over one-word
// slots, each a pointer to one allocation holding the value and the key bytes
// behind it, with sixteen bits of the key's hash in the pointer's unused top.
//
// std::unordered_map reached a key through the bucket, the node BEFORE the
// match, the match, and a heap block for any key past 15 bytes -- three or four
// dependent misses a lookup once the keyspace is out of cache.  Here it is the
// slot line and the entry, and the slot line can be fetched ahead.
//
// Each table places keys by a random seed of its own, so one table's slot order says nothing of where its keys go in
// another: a follower filled in its primary's order made one cluster of a third of its slots and probed it per key.
//
// Entries never move once placed, except when the whole table is rebuilt: an
// erase leaves a tombstone rather than shifting a neighbour back, so a SCAN
// walking slot order sees every key that stayed, and scan_epoch() changes on
// every rebuild so a cursor from before one starts again.

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <compare>
#include <cstring>
#include <iterator>
#include <stdexcept>
#include <new>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <random>
#include <atomic>
#include <unistd.h>

#include "../../shared/util/transparent_string.h"

// Every key_table erase in this process, so an owner of several tables asks in one compare whether any may now be sparse.
inline std::atomic<uint64_t> key_table_erasures{0};

inline void key_table_note_erase() noexcept
{
    key_table_erasures.store(key_table_erasures.load(std::memory_order_relaxed) + 1, std::memory_order_relaxed);
}

template <class V>
class key_table
{
public:
    struct entry;

    // An entry's key: its bytes follow the entry in the same block, so the
    // length is all it holds -- four bytes where a string_view took sixteen,
    // which moved a string key's block from 72 to 64 bytes of malloc chunk.
    // Not copyable, because a copy would find some other block's bytes.
    class key_ref
    {
        uint32_t m_n;
        friend class key_table;
        explicit key_ref(uint32_t n) : m_n(n) {}

    public:
        key_ref(const key_ref&) = delete;
        key_ref& operator=(const key_ref&) = delete;

        const char* data() const { return reinterpret_cast<const char*>(this) + sizeof(entry); }
        size_t size()   const { return m_n; }
        size_t length() const { return m_n; }
        bool   empty()  const { return m_n == 0; }
        const char* begin() const { return data(); }
        const char* end()   const { return data() + m_n; }
        char operator[](size_t i) const { return data()[i]; }
        std::string_view view() const { return { data(), m_n }; }
        operator std::string_view() const { return view(); }
        std::string_view substr(size_t pos, size_t n = std::string_view::npos) const { return view().substr(pos, n); }

        friend bool operator==(const key_ref& a, std::string_view b) { return a.view() == b; }
        friend bool operator==(const key_ref& a, const key_ref& b) { return a.view() == b.view(); }
        friend auto operator<=>(const key_ref& a, std::string_view b) { return a.view() <=> b; }
    };

    // Two members only, so `auto& [key, value] = *it` binds as it did for a
    // std::pair; the key's bytes follow the struct in the same block.
    struct entry
    {
        key_ref                          first;
        [[no_unique_address]] V          second;
    };

private:
    // A slot is one word: 0 empty, 1 a tombstone, and otherwise an entry's
    // address with the top sixteen bits of its key's hash above it.  Half the
    // sixteen bytes a hash and a pointer took, and at the three-quarter load
    // limit that was 21-43 bytes a key, the largest single cost of a small one.
    static constexpr uint64_t EMPTY = 0;
    static constexpr uint64_t TOMB  = 1;
    static constexpr int      TAG_SHIFT = 48;
    static constexpr uint64_t ADDR_MASK = (uint64_t{1} << TAG_SHIFT) - 1;

    struct slot
    {
        uint64_t w;
        entry* e() const { return reinterpret_cast<entry*>(w & ADDR_MASK); }
        bool live() const { return w > TOMB; }
    };

    static uint64_t hash_of(std::string_view k) { return string_hash{}(k); }
    // A seed no other table shares, in this process or another forked from the same parent; odd, so never 0.
    static uint32_t next_seed()
    {
        static const uint64_t base = (uint64_t{std::random_device{}()} << 32) ^ std::random_device{}();
        static std::atomic<uint64_t> n{0};
        uint64_t z = base ^ (uint64_t(::getpid()) << 40) ^ n.fetch_add(0x9E3779B97F4A7C15ull, std::memory_order_relaxed);
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
        return static_cast<uint32_t>(z ^ (z >> 31)) | 1;
    }
    // The slot a hash starts its probe at: the top bits of hash and seed multiplied, over a power-of-two capacity, so a
    // table grown keeps its order and a rebuild writes the new array front to back.
    size_t home(uint64_t h) const
    {
        const uint64_t s = (uint64_t{m_seed} << 32) | m_seed;
        return static_cast<size_t>(((h ^ s) * 0x9E3779B97F4A7C15ull) >> (64 - __builtin_ctzll(m_cap)));
    }
    static uint64_t tag_of(uint64_t h) { return h & ~ADDR_MASK; }
    static uint64_t word(uint64_t h, entry* e) { return tag_of(h) | reinterpret_cast<uint64_t>(e); }

    template <class... A>
    static entry* make_entry(std::string_view k, A&&... a)
    {
        if (k.size() > UINT32_MAX)
            throw std::length_error("key_table: key over 4 GiB");
        void* mem = ::operator new(sizeof(entry) + (k.empty() ? 1 : k.size()));
        // A heap address above 48 bits would lose its top to the tag, which
        // Linux never hands out without being asked for one.
        if (reinterpret_cast<uint64_t>(mem) & ~ADDR_MASK)
            std::abort();
        char* kb  = static_cast<char*>(mem) + sizeof(entry);
        if (!k.empty()) std::memcpy(kb, k.data(), k.size());
        try
        {
            return ::new (mem) entry{ key_ref(static_cast<uint32_t>(k.size())), V(std::forward<A>(a)...) };
        }
        catch (...)
        {
            ::operator delete(mem);
            throw;
        }
    }

    static void drop_entry(entry* e)
    {
        e->~entry();
        ::operator delete(static_cast<void*>(e));
    }

public:
    template <bool Const>
    class basic_iterator
    {
        using table_ptr = std::conditional_t<Const, const key_table*, key_table*>;
        table_ptr m_t{nullptr};
        size_t    m_i{0};
        friend class key_table;

        basic_iterator(table_ptr t, size_t i) : m_t(t), m_i(i) { skip(); }
        void skip()
        {
            while (m_i < m_t->m_cap && !m_t->m_slots[m_i].live()) ++m_i;
        }

    public:
        using iterator_category = std::forward_iterator_tag;
        using value_type        = entry;
        using difference_type   = std::ptrdiff_t;
        using reference         = std::conditional_t<Const, const entry&, entry&>;
        using pointer           = std::conditional_t<Const, const entry*, entry*>;

        basic_iterator() = default;
        // A mutable iterator is usable wherever a const one is asked for.
        template <bool C = Const, class = std::enable_if_t<C>>
        basic_iterator(const basic_iterator<false>& o) : m_t(o.m_t), m_i(o.m_i) {}

        reference operator*()  const { return *m_t->m_slots[m_i].e(); }
        pointer   operator->() const { return m_t->m_slots[m_i].e(); }
        basic_iterator& operator++() { ++m_i; skip(); return *this; }
        basic_iterator  operator++(int) { auto c = *this; ++*this; return c; }
        friend bool operator==(const basic_iterator& a, const basic_iterator& b) { return a.m_i == b.m_i; }
        friend bool operator!=(const basic_iterator& a, const basic_iterator& b) { return a.m_i != b.m_i; }

        template <bool> friend class basic_iterator;
    };

    using iterator       = basic_iterator<false>;
    using const_iterator = basic_iterator<true>;

    // What walk_buckets() iterates: one slot, holding one entry or none.
    template <bool Const>
    class basic_local_iterator
    {
        using ptr = std::conditional_t<Const, const entry*, entry*>;
        ptr m_e{nullptr};

    public:
        basic_local_iterator() = default;
        explicit basic_local_iterator(ptr e) : m_e(e) {}
        std::conditional_t<Const, const entry&, entry&> operator*() const { return *m_e; }
        ptr operator->() const { return m_e; }
        basic_local_iterator& operator++() { m_e = nullptr; return *this; }
        friend bool operator==(const basic_local_iterator& a, const basic_local_iterator& b) { return a.m_e == b.m_e; }
        friend bool operator!=(const basic_local_iterator& a, const basic_local_iterator& b) { return a.m_e != b.m_e; }
    };

    using local_iterator       = basic_local_iterator<false>;
    using const_local_iterator = basic_local_iterator<true>;

    key_table() = default;
    key_table(const key_table& o)
    {
        if (o.m_cap == 0)
            return;
        m_slots = static_cast<slot*>(std::calloc(o.m_cap, sizeof(slot)));
        if (!m_slots)
            throw std::bad_alloc();
        m_cap = o.m_cap;
        m_seed = o.m_seed;
        try
        {
            // Slot for slot, tombstones included, so the copy probes alike.
            for (size_t i = 0; i < m_cap; ++i)
            {
                const slot& src = o.m_slots[i];
                if (src.live())
                {
                    entry* e = make_entry(src.e()->first, src.e()->second);
                    m_slots[i].w = (src.w & ~ADDR_MASK) | reinterpret_cast<uint64_t>(e);
                    ++m_size;
                }
                else
                    m_slots[i] = src;
            }
        }
        catch (...)
        {
            release();
            throw;
        }
        m_tombs = o.m_tombs;
    }
    key_table& operator=(const key_table& o)
    {
        if (this != &o)
        {
            key_table copy(o);
            *this = std::move(copy);
        }
        return *this;
    }
    key_table(key_table&& o) noexcept { steal(o); }
    key_table& operator=(key_table&& o) noexcept
    {
        if (this != &o) { release(); steal(o); }
        return *this;
    }
    ~key_table() { release(); }

    size_t size()  const { return m_size; }
    bool   empty() const { return m_size == 0; }

    iterator       begin()       { return iterator(this, 0); }
    iterator       end()         { return iterator(this, m_cap); }
    const_iterator begin() const { return const_iterator(this, 0); }
    const_iterator end()   const { return const_iterator(this, m_cap); }

    // The first entry at or after slot `i` taken modulo the capacity, wrapping to the front, so a random `i` costs
    // capacity over size slots where begin() costs every slot emptied ahead of it.
    const_iterator at_or_after(size_t i) const
    {
        if (m_cap == 0)
            return end();
        const_iterator it(this, i & (m_cap - 1));
        return it == end() ? begin() : it;
    }

    // An entry drawn alike for every one, a slot at random until a live one, where at_or_after() favours an entry
    // behind empty slots; past 256 misses the table is that sparse and at_or_after() answers.
    template <class Draw>
    const_iterator at_random(Draw&& draw) const
    {
        if (m_size == 0)
            return end();
        size_t i = 0;
        for (int t = 0; t < 256; ++t)
        {
            i = static_cast<size_t>(draw()) & (m_cap - 1);
            if (m_slots[i].live())
                return const_iterator(this, i);
        }
        return at_or_after(i);
    }

    size_t               bucket_count() const { return m_cap; }
    local_iterator       begin(size_t b)       { return local_iterator(m_slots[b].live() ? m_slots[b].e() : nullptr); }
    local_iterator       end(size_t)           { return local_iterator(); }
    const_local_iterator begin(size_t b) const { return const_local_iterator(m_slots[b].live() ? m_slots[b].e() : nullptr); }
    const_local_iterator end(size_t)   const { return const_local_iterator(); }

    // Changes whenever entries change slots, which bucket_count() alone does
    // not say when a rebuild keeps the capacity.
    uint32_t scan_epoch() const { return m_epoch; }

    iterator find(std::string_view k)
    {
        const size_t i = locate(k, hash_of(k));
        return iterator(this, i == NPOS ? m_cap : i);
    }
    const_iterator find(std::string_view k) const
    {
        const size_t i = locate(k, hash_of(k));
        return const_iterator(this, i == NPOS ? m_cap : i);
    }
    // The value under k, or null, with the hash a look-ahead already took (hash_for_prefetch()'s) and no iterator,
    // whose constructor walks to the next live slot.
    V* find_value(std::string_view k, uint64_t h)
    {
        const size_t i = locate(k, h);
        return i == NPOS ? nullptr : &m_slots[i].e()->second;
    }
    size_t count(std::string_view k) const { return locate(k, hash_of(k)) == NPOS ? 0 : 1; }
    bool   contains(std::string_view k) const { return count(k) != 0; }

    // The slots a table made for n entries has.
    static size_t capacity_for(size_t n)
    {
        size_t want = MIN_CAP;
        while (want < n * 2) want <<= 1;
        return want;
    }
    // The slots the table has once one more entry is in.
    size_t capacity_after_insert() const
    {
        if (room_for_one()) return m_cap;
        const size_t want = capacity_for(m_size + 1);   // at most half full after
        return want < m_cap ? m_cap : want;
    }

    // Room for n entries without a rebuild.
    void reserve(size_t n)
    {
        const size_t want = capacity_for(n);
        if (want > m_cap) rebuild(want);
    }

    // Two steps ahead of a find(): the slot's line first, and once that has
    // had time to arrive, the entry its home slot points at.
    static uint64_t hash_for_prefetch(std::string_view k) { return hash_of(k); }
    void prefetch_slot(uint64_t h) const
    {
        if (m_cap) __builtin_prefetch(&m_slots[home(h)]);
    }
    void prefetch_entry(uint64_t h) const
    {
        if (!m_cap) return;
        const slot& s = m_slots[home(h)];
        if (s.live() && tag_of(s.w) == tag_of(h)) __builtin_prefetch(s.e());
    }

    template <class... A>
    std::pair<iterator, bool> try_emplace(std::string_view k, A&&... a)
    {
        const uint64_t h = hash_of(k);
        size_t i = locate(k, h);
        if (i != NPOS)
            return { iterator(this, i), false };
        reserve_one();
        i = free_slot(h);
        entry* e = make_entry(k, std::forward<A>(a)...);
        occupy(i, h, e);
        return { iterator(this, i), true };
    }

    template <class... A>
    std::pair<iterator, bool> emplace(std::string_view k, A&&... a)
    {
        return try_emplace(k, std::forward<A>(a)...);
    }

    template <class M>
    std::pair<iterator, bool> insert_or_assign(std::string_view k, M&& v)
    {
        auto r = try_emplace(k, std::forward<M>(v));
        if (!r.second)
            r.first->second = std::forward<M>(v);
        return r;
    }

    V& operator[](std::string_view k) { return try_emplace(k).first->second; }

    iterator erase(const_iterator pos)
    {
        const size_t i = pos.m_i;
        vacate(i);
        return iterator(this, i + 1);
    }
    iterator erase(iterator pos) { return erase(const_iterator(pos)); }

    size_t erase(std::string_view k)
    {
        const size_t i = locate(k, hash_of(k));
        if (i == NPOS)
            return 0;
        vacate(i);
        return 1;
    }

    // Back to no table at all, so a FLUSHALL returns the slots as well.
    void clear() { release(); ++m_epoch; key_table_note_erase(); }

    // Rebuilt for what it holds once seven eighths of its slots stand empty, so a walk, a random draw and the memory
    // follow what is held now and not the most it ever held. Entries keep their addresses; iterators do not, so this
    // is called where none is held, never from erase().
    bool shrink_if_sparse()
    {
        if (m_cap <= 64 || m_size * 8 >= m_cap)
            return false;
        rebuild(capacity_for(m_size));
        return true;
    }

private:
    static constexpr size_t NPOS = ~size_t{0};
    // Small, because a hash or set held as a value is often a handful of
    // fields and pays for its slots whether they are used or not.
    static constexpr size_t MIN_CAP = 4;

    slot*    m_slots{nullptr};
    size_t   m_cap{0};
    size_t   m_size{0};
    size_t   m_tombs{0};
    uint32_t m_epoch{0};
    // In the four bytes after m_epoch that alignment left, so a table is no larger for it; 0 until it has slots.
    uint32_t m_seed{0};

    size_t locate(std::string_view k, uint64_t h) const
    {
        if (m_size == 0)
            return NPOS;
        const size_t   mask = m_cap - 1;
        const uint64_t tag  = tag_of(h);
        for (size_t i = home(h);; i = (i + 1) & mask)
        {
            const slot& s = m_slots[i];
            if (s.live() && tag_of(s.w) == tag && string_equal{}(s.e()->first, k))
                return i;
            if (s.w == EMPTY)
                return NPOS;
        }
    }

    // The first tombstone or empty slot on h's probe path; room is certain
    // after reserve_one().
    size_t free_slot(uint64_t h) const
    {
        const size_t mask = m_cap - 1;
        for (size_t i = home(h);; i = (i + 1) & mask)
            if (!m_slots[i].live())
                return i;
    }

    void occupy(size_t i, uint64_t h, entry* e)
    {
        if (m_slots[i].w == TOMB) --m_tombs;
        m_slots[i].w = word(h, e);
        ++m_size;
    }

    void vacate(size_t i)
    {
        drop_entry(m_slots[i].e());
        --m_size;
        key_table_note_erase();
        const size_t mask = m_cap - 1;
        // A tombstone is only needed where a probe might have to pass it, so
        // one followed by an empty slot is empty, and so are the tombstones
        // that only it was holding up.
        if (m_slots[(i + 1) & mask].w == EMPTY)
        {
            m_slots[i].w = EMPTY;
            for (size_t j = (i - 1) & mask; m_slots[j].w == TOMB; j = (j - 1) & mask)
            {
                m_slots[j].w = EMPTY;
                --m_tombs;
            }
        }
        else
        {
            m_slots[i].w = TOMB;
            ++m_tombs;
        }
    }

    // Keeps live and dead slots under three quarters, past which linear
    // probing's runs grow faster than the table does.
    bool room_for_one() const { return m_cap && (m_size + m_tombs + 1) * 4 <= m_cap * 3; }
    void reserve_one()
    {
        if (!room_for_one())
            rebuild(capacity_after_insert());
    }

    void rebuild(size_t cap)
    {
        slot* fresh = static_cast<slot*>(std::calloc(cap, sizeof(slot)));
        if (!fresh)
            throw std::bad_alloc();
        // The slot keeps only the top of the hash, so the home slot is hashed
        // again from the key; a table's first array takes its seed.
        const size_t mask = cap - 1;
        const slot*  old  = m_slots;
        const size_t old_cap = m_cap;
        m_slots = fresh;
        m_cap   = cap;
        if (m_seed == 0)
            m_seed = next_seed();
        for (size_t i = 0; i < old_cap; ++i)
        {
            const slot& s = old[i];
            if (!s.live())
                continue;
            size_t j = home(hash_of(s.e()->first));
            while (fresh[j].w != EMPTY) j = (j + 1) & mask;
            fresh[j] = s;
        }
        std::free(const_cast<slot*>(old));
        m_tombs = 0;
        ++m_epoch;
    }

    void release()
    {
        for (size_t i = 0; i < m_cap; ++i)
            if (m_slots[i].live()) drop_entry(m_slots[i].e());
        std::free(m_slots);
        m_slots = nullptr;
        m_cap = m_size = m_tombs = 0;
        // A table emptied, as by FLUSHALL, is filled again by a new seed.
        m_seed = 0;
    }

    void steal(key_table& o)
    {
        m_slots = o.m_slots; m_cap = o.m_cap; m_size = o.m_size;
        m_tombs = o.m_tombs; m_epoch = o.m_epoch + 1; m_seed = o.m_seed;
        o.m_slots = nullptr; o.m_cap = o.m_size = o.m_tombs = 0;
    }
};

// The members of a set: a key_table whose entries carry no value, iterated as
// the keys themselves.
class key_set
{
    struct none {};
    using table = key_table<none>;
    table m_t;

public:
    class const_iterator
    {
        table::const_iterator m_it;
        friend class key_set;
        explicit const_iterator(table::const_iterator it) : m_it(it) {}

    public:
        using iterator_category = std::forward_iterator_tag;
        // By value, since a member is stored as a key_ref and not as a view.
        using value_type        = std::string_view;
        using difference_type   = std::ptrdiff_t;
        using reference         = std::string_view;
        using pointer           = const table::key_ref*;

        const_iterator() = default;
        reference operator*()  const { return m_it->first; }
        pointer   operator->() const { return &m_it->first; }
        const_iterator& operator++() { ++m_it; return *this; }
        const_iterator  operator++(int) { auto c = *this; ++m_it; return c; }
        friend bool operator==(const const_iterator& a, const const_iterator& b) { return a.m_it == b.m_it; }
        friend bool operator!=(const const_iterator& a, const const_iterator& b) { return a.m_it != b.m_it; }
    };
    using iterator = const_iterator;

    class const_local_iterator
    {
        table::const_local_iterator m_it;

    public:
        explicit const_local_iterator(table::const_local_iterator it) : m_it(it) {}
        std::string_view operator*() const { return m_it->first; }
        const_local_iterator& operator++() { ++m_it; return *this; }
        friend bool operator==(const const_local_iterator& a, const const_local_iterator& b) { return a.m_it == b.m_it; }
        friend bool operator!=(const const_local_iterator& a, const const_local_iterator& b) { return a.m_it != b.m_it; }
    };

    size_t size()  const { return m_t.size(); }
    bool   empty() const { return m_t.empty(); }
    const_iterator begin() const { return const_iterator(m_t.begin()); }
    const_iterator end()   const { return const_iterator(m_t.end()); }
    const_iterator at_or_after(size_t i) const { return const_iterator(m_t.at_or_after(i)); }
    template <class Draw>
    const_iterator at_random(Draw&& draw) const { return const_iterator(m_t.at_random(draw)); }

    size_t               bucket_count() const { return m_t.bucket_count(); }
    size_t capacity_after_insert() const { return m_t.capacity_after_insert(); }
    const_local_iterator begin(size_t b) const { return const_local_iterator(m_t.begin(b)); }
    const_local_iterator end(size_t b)   const { return const_local_iterator(m_t.end(b)); }
    uint32_t             scan_epoch()   const { return m_t.scan_epoch(); }

    std::pair<iterator, bool> insert(std::string_view k)
    {
        auto r = m_t.try_emplace(k);
        return { const_iterator(r.first), r.second };
    }
    std::pair<iterator, bool> emplace(std::string_view k) { return insert(k); }

    const_iterator find(std::string_view k) const { return const_iterator(m_t.find(k)); }
    size_t count(std::string_view k)    const { return m_t.count(k); }
    bool   contains(std::string_view k) const { return m_t.count(k) != 0; }
    size_t erase(std::string_view k) { return m_t.erase(k); }
    iterator erase(const_iterator pos) { return const_iterator(m_t.erase(pos.m_it)); }
    void   clear() { m_t.clear(); }
    void   reserve(size_t n) { m_t.reserve(n); }
    bool   shrink_if_sparse() { return m_t.shrink_if_sparse(); }
};
