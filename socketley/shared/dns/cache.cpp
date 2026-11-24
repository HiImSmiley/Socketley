#include "cache.h"
#include "../util/crc.h"
#include "wire.h"
#include "../util/keyed_hash.h"
#include "../util/random_id.h"

#include <algorithm>
#include <cstring>
#include <limits>
#include <vector>
#include <ctime>
#include <memory>
#include <new>

namespace socketley::dns
{

namespace
{

constexpr uint32_t magic_value = 0x534b4c51u;   // 'SKLQ'
// 2: buckets of one offset each, collisions chained through the entries, 40-byte heads in 8-byte units. A region of
// another version is not attached, so a runtime of this build starts from a cold cache (a snapshot is read back still,
// its format being the entries' and not the region's).
constexpr uint32_t format_version = 2;
constexpr uint32_t shard_slots = 64;
constexpr size_t   unit = 8;
// One bucket for every this many bytes of arena: three entries of a small answer each when the ring is full, so a
// chain is short, and an index of a sixty-fourth of the arena, which a cache an eighth full touches all of.
constexpr size_t   arena_per_bucket = 256;
// The entries a lookup follows down one chain before it gives up: past the buckets' worth of a full ring, only a
// chain written over and over again is longer.
constexpr int      max_hops = 64;
// An older copy of a key a writer looks for to mark gone, once its new one is first in the chain.
constexpr int      dedupe_hops = 16;

static_assert(std::atomic<uint64_t>::is_always_lock_free && std::atomic<uint32_t>::is_always_lock_free,
              "the cache needs lock-free atomics to cross a process boundary");

size_t round_up(size_t n, size_t to) { return (n + to - 1) / to * to; }

}   // namespace

struct alignas(4096) cache::header
{
    std::atomic<uint32_t> magic;
    uint32_t version;
    uint64_t total_len;
    uint64_t arena_len;
    uint32_t bucket_bits;
    // Set by the first shard 0 to read a snapshot into this region, so one restarted later reads none on top.
    std::atomic<uint32_t> restore_claimed;
    uint64_t sip_k0, sip_k1;
    // Raised by a flush of everything: an entry written under another generation is gone.
    alignas(64) std::atomic<uint32_t> generation;
    // Ring positions in bytes, which only grow; an entry at `pos` is whole while head <= pos + arena_len.
    alignas(64) std::atomic<uint64_t> head;
    alignas(64) counters c;
};

// A bucket: the newest entry of its chain, as its offset in the ring in units plus one; 0 for none, so a region of
// zeroed pages is one of empty buckets and an index no lookup reached costs nothing.
struct cache::bucket
{
    std::atomic<uint32_t> first;
};

namespace
{

// The word an entry is valid by, stored last: its position plus one, whether it is gone (a flush, a newer copy) and
// whether a shard claimed its refresh, and its hits. Readers change it by compare-and-swap alone, which an entry
// written over meanwhile -- another position -- fails, so a reader never writes into another entry.
constexpr uint64_t word_of(uint64_t pos) { return (pos + 1) << 10; }
constexpr uint64_t pos_of(uint64_t word) { return (word >> 10) - 1; }
constexpr uint64_t dead_bit = 1u << 9;
constexpr uint64_t claimed_bit = 1u << 8;
constexpr unsigned hits_of(uint64_t word) { return word & 0xFF; }

struct entry_head
{
    std::atomic<uint64_t> word;
    // The next older entry of its bucket (as a bucket names one), 0 for none.
    std::atomic<uint32_t> next;
    uint32_t inserted;
    uint32_t ttl;        // fresh for this long after `inserted`
    uint32_t stale;      // and then served stale for this long (RFC 8767)
    uint16_t units;      // the whole entry, this head included
    uint16_t generation; // the region's generation when it was written, its low half
    uint16_t qtype;
    uint8_t  an, ns, ar;
    uint8_t  keylen;
    uint8_t  ttl_count;
    uint8_t  flags;
    uint8_t  view;
    uint8_t  rcode;
    // what (bits 0-1), ad (2), status (3-4), the bytes of padding after the data (5-7)
    uint8_t  bits;
    // Its bucket's low byte: a chain that leads into an entry written over for another bucket ends there.
    uint8_t  bucket_check;
};
static_assert(sizeof(entry_head) == 40);

uint8_t what_of(const entry_head& e) { return e.bits & 3; }
bool ad_of(const entry_head& e) { return (e.bits >> 2) & 1; }
uint8_t status_of(const entry_head& e) { return (e.bits >> 3) & 3; }
size_t data_len_of(const entry_head& e)
{
    const size_t whole = size_t(e.units) * unit, fixed = sizeof(entry_head) + e.keylen + 2u * e.ttl_count;
    const size_t pad = e.bits >> 5;
    return whole >= fixed + pad ? whole - fixed - pad : 0;
}

}   // namespace

uint32_t cache::now()
{
    timespec ts{};
    ::clock_gettime(CLOCK_MONOTONIC_COARSE, &ts);
    return static_cast<uint32_t>(ts.tv_sec);
}

size_t cache::region_size(size_t maxmemory)
{
    const size_t arena = round_up(std::max<size_t>(maxmemory, 1u << 20), unit);
    size_t buckets = 1;
    while (buckets * arena_per_bucket < arena)
        buckets <<= 1;
    return sizeof(header) + round_up(buckets * sizeof(bucket), alignof(entry_head)) + arena;
}

bool cache::format(void* base, size_t len)
{
    static_assert(sizeof(bucket) == 4);
    // A region is a mapping, page-aligned as the header's type says; anything else is not one.
    if (!base || reinterpret_cast<uintptr_t>(base) % alignof(header) ||
        len < sizeof(header) + sizeof(bucket) + (1u << 20))
        return false;
    // The largest power of two of buckets that leaves an arena of about arena_per_bucket bytes each.
    uint32_t bits = 0;
    while ((sizeof(header) + (size_t(2) << bits) * (sizeof(bucket) + arena_per_bucket)) <= len)
        ++bits;
    const size_t buckets = size_t(1) << bits;
    const size_t index = round_up(buckets * sizeof(bucket), alignof(entry_head));
    size_t arena = (len - sizeof(header) - index) / unit * unit;
    // An offset in units fits a bucket's word, its zero kept for none.
    arena = std::min<size_t>(arena, (size_t(UINT32_MAX) - 1) * unit);
    if (arena < (1u << 16))
        return false;
    auto* h = new (base) header{};
    h->magic.store(0, std::memory_order_relaxed);
    h->version = format_version;
    h->total_len = len;
    h->arena_len = arena;
    h->bucket_bits = bits;
    // The hash key is the region's, the same in every shard, drawn here so no two regions share one.
    sip_key k{};
    if (!random_bytes(&k, sizeof k))
        return false;
    h->sip_k0 = k.k0;
    h->sip_k1 = k.k1;
    // The buckets are left as the zeroed pages they are: each empty, none of them touched.
    // Positions start one ring in, so no entry's word is that of a position below the ring.
    h->head.store(arena, std::memory_order_relaxed);
    h->magic.store(magic_value, std::memory_order_release);
    return true;
}

bool cache::attach_readonly(const void* base, size_t len)
{
    if (!attach(const_cast<void*>(base), len, 0))
        return false;
    m_readonly = true;
    return true;
}

bool cache::attach(void* base, size_t len, uint32_t shard)
{
    m_h = nullptr;
    m_readonly = false;
    if (!base || reinterpret_cast<uintptr_t>(base) % alignof(header) || shard >= shard_slots)
        return false;
    auto* h = static_cast<header*>(base);
    if (len < sizeof(header) || h->magic.load(std::memory_order_acquire) != magic_value ||
        h->version != format_version || h->total_len != len || h->bucket_bits > 34)
        return false;
    const size_t buckets = size_t(1) << h->bucket_bits;
    const size_t index = round_up(buckets * sizeof(bucket), alignof(entry_head));
    if (sizeof(header) + index + h->arena_len > len || h->arena_len % unit || h->arena_len < (1u << 16) ||
        h->arena_len > (size_t(UINT32_MAX) - 1) * unit)
        return false;
    m_h = h;
    m_buckets = reinterpret_cast<bucket*>(static_cast<uint8_t*>(base) + sizeof(header));
    m_arena = static_cast<uint8_t*>(base) + sizeof(header) + index;
    m_arena_len = h->arena_len;
    m_mask = buckets - 1;
    m_shard = shard;
    return true;
}

bool cache::claim_restore()
{
    uint32_t none = 0;
    return m_h && !m_readonly && m_h->restore_claimed.compare_exchange_strong(none, 1, std::memory_order_acq_rel);
}

const cache::counters* cache::counted() const
{
    return m_h ? &m_h->c : nullptr;
}

uint64_t cache::entries_bytes() const
{
    if (!m_h)
        return 0;
    const uint64_t written = m_h->head.load(std::memory_order_relaxed) - m_arena_len;
    return std::min<uint64_t>(written, m_arena_len);
}

uint64_t cache::hash(const key& k) const
{
    uint8_t buf[max_name + 8];
    const size_t n = std::min(k.qname.size(), size_t(max_name));
    std::memcpy(buf, k.qname.data(), n);
    buf[n] = static_cast<uint8_t>(k.qtype >> 8);
    buf[n + 1] = static_cast<uint8_t>(k.qtype);
    buf[n + 2] = static_cast<uint8_t>(k.qclass >> 8);
    buf[n + 3] = static_cast<uint8_t>(k.qclass);
    buf[n + 4] = k.flags;
    buf[n + 5] = k.view;
    buf[n + 6] = static_cast<uint8_t>(k.what);
    return siphash24(sip_key{m_h->sip_k0, m_h->sip_k1}, std::string_view(reinterpret_cast<char*>(buf), n + 7));
}

uint64_t cache::take_space(uint32_t len)
{
    uint64_t h = m_h->head.load(std::memory_order_relaxed);
    for (;;)
    {
        const uint64_t off = h % m_arena_len;
        // An entry never wraps: the tail too short for it is passed over.
        const uint64_t pos = off + len > m_arena_len ? h + (m_arena_len - off) : h;
        if (m_h->head.compare_exchange_weak(h, pos + len, std::memory_order_acq_rel, std::memory_order_relaxed))
        {
            // What this writer stores next comes after the head that tells readers it is being written over.
            std::atomic_thread_fence(std::memory_order_release);
            return pos;
        }
    }
}

size_t cache::read_entry(uint32_t index, uint8_t* scratch, size_t cap, uint64_t& pos, uint64_t& word,
                         uint32_t* need) const
{
    pos = 0;
    word = 0;
    if (index == 0)
        return 0;
    const uint64_t off = uint64_t(index - 1) * unit;
    if (off + sizeof(entry_head) > m_arena_len)
        return 0;
    const auto* e = reinterpret_cast<const entry_head*>(m_arena + off);
    const uint64_t w = e->word.load(std::memory_order_acquire);
    if ((w >> 10) == 0)
        return 0;
    const uint64_t p = pos_of(w);
    const uint64_t head = m_h->head.load(std::memory_order_acquire);
    if (p < m_arena_len || p % m_arena_len != off || p >= head || head > p + m_arena_len)
        return 0;
    const size_t len = size_t(e->units) * unit;
    if (len < sizeof(entry_head) || off + len > m_arena_len)
        return 0;
    if (len > cap)
    {
        if (need)
            *need = static_cast<uint32_t>(len);
        return 0;
    }
    std::memcpy(scratch, e, len);
    std::atomic_thread_fence(std::memory_order_acquire);
    // Whole if it still is the entry of that position and the head has not come round to it meanwhile; a hit or a
    // mark another shard made between the two reads changes no byte that was copied but the word's low bits.
    if ((e->word.load(std::memory_order_relaxed) >> 10) != (w >> 10) ||
        m_h->head.load(std::memory_order_relaxed) > p + m_arena_len)
        return 0;
    pos = p;
    word = w;
    return len;
}

const uint8_t* cache::copy_entry(uint32_t index, uint8_t* small, size_t small_cap, size_t& len, uint64_t& pos,
                                 uint64_t& word) const
{
    uint32_t need = 0;
    len = read_entry(index, small, small_cap, pos, word, &need);
    if (len || need == 0)
        return small;
    thread_local std::unique_ptr<uint8_t[]> big;
    if (!big)
        big = std::make_unique_for_overwrite<uint8_t[]>(max_entry);
    len = read_entry(index, big.get(), max_entry, pos, word);
    return big.get();
}

bool cache::matches(const uint8_t* scratch, size_t len, const key& k) const
{
    const auto* e = reinterpret_cast<const entry_head*>(scratch);
    return e->generation == static_cast<uint16_t>(m_h->generation.load(std::memory_order_relaxed)) &&
           static_cast<uint8_t>(k.what) == what_of(*e) && e->flags == k.flags && e->view == k.view &&
           e->qtype == k.qtype && e->keylen == k.qname.size() &&
           sizeof(entry_head) + e->keylen + 2u * e->ttl_count <= len &&
           std::memcmp(scratch + sizeof(entry_head), k.qname.data(), e->keylen) == 0;
}

bool cache::mark(uint64_t pos, uint64_t set)
{
    auto* e = reinterpret_cast<entry_head*>(m_arena + pos % m_arena_len);
    uint64_t w = e->word.load(std::memory_order_relaxed);
    while ((w >> 10) == (word_of(pos) >> 10))
        if (e->word.compare_exchange_weak(w, w | set, std::memory_order_relaxed))
            return true;
    return false;
}

size_t cache::lookup(const key& k, uint8_t* out, size_t question_end, size_t cap, uint32_t now_s, hit_info& info,
                     bool allow_stale)
{
    info = hit_info{};
    if (!m_h || question_end < header_len || question_end > cap)
        return 0;
    if (k.qclass != rclass::IN)
    {
        if (!m_readonly)
            m_h->c.misses.fetch_add(1, std::memory_order_relaxed);
        return 0;
    }
    const uint64_t h = hash(k);
    const uint64_t bi = h & m_mask;
    uint32_t index = m_buckets[bi].first.load(std::memory_order_acquire);
    uint64_t newer = std::numeric_limits<uint64_t>::max();
    alignas(64) uint8_t small[small_entry];
    for (int hop = 0; index && hop < max_hops; ++hop)
    {
        size_t len = 0;
        uint64_t pos = 0, word = 0;
        const uint8_t* scratch = copy_entry(index, small, sizeof small, len, pos, word);
        // Written over, or being written: what the chain held past here went before it, and is gone too.
        if (len == 0)
        {
            if (!m_readonly && hop == 0)
                m_h->c.torn.fetch_add(1, std::memory_order_relaxed);
            break;
        }
        // A chain only goes back in time, and stays in its bucket; anything else is one written over meanwhile.
        const auto* e = reinterpret_cast<const entry_head*>(scratch);
        if (pos >= newer || e->bucket_check != static_cast<uint8_t>(bi))
            break;
        newer = pos;
        index = e->next.load(std::memory_order_relaxed);
        if ((word & dead_bit) || !matches(scratch, len, k))
            continue;
        const size_t data_len = data_len_of(*e);
        const uint32_t fresh_until = e->inserted + e->ttl, stale_until = fresh_until + e->stale;
        const bool fresh = now_s < fresh_until;
        if (!fresh && (!allow_stale || now_s >= stale_until))
            continue;
        if (question_end + data_len > cap)
        {
            info.too_large = true;
            info.how = fresh ? found::fresh : found::stale;
            info.rcode = e->rcode;
            info.ad = ad_of(*e);
            info.status = status_of(*e);
            return 0;
        }
        const uint8_t* offs = scratch + sizeof(entry_head) + e->keylen;
        const uint8_t* data = offs + 2u * e->ttl_count;
        std::memcpy(out + question_end, data, data_len);
        const uint32_t elapsed = now_s > e->inserted ? now_s - e->inserted : 0;
        for (uint16_t i = 0; i < e->ttl_count; ++i)
        {
            uint16_t at = 0;
            std::memcpy(&at, offs + 2 * i, 2);
            if (size_t(at) + 4 > data_len)
                return 0;
            uint8_t* t = out + question_end + at;
            const uint32_t orig = rd32(t);
            // A stale answer is given 30 seconds, whatever its records said (RFC 8767 4).
            wr32(t, fresh ? (orig > elapsed ? orig - elapsed : 0) : 30);
        }
        wr16(out + 6, e->an);
        wr16(out + 8, e->ns);
        wr16(out + 10, e->ar);
        info.how = fresh ? found::fresh : found::stale;
        info.rcode = e->rcode;
        info.ad = ad_of(*e);
        info.status = status_of(*e);
        info.ttl_left = fresh ? fresh_until - now_s : 0;
        info.an = e->an;
        info.ns = e->ns;
        info.ar = e->ar;

        // A reader of the region alone writes nothing into it.
        if (m_readonly)
            return question_end + data_len;
        // A hit counted and, in the last tenth of an entry worth refreshing, the refresh claimed for one shard alone;
        // an entry written over meanwhile fails the swap and is left as it is.
        auto* live = reinterpret_cast<entry_head*>(m_arena + pos % m_arena_len);
        uint64_t w = live->word.load(std::memory_order_relaxed);
        unsigned hits = hits_of(w);
        if ((w >> 10) == (word >> 10))
        {
            hits = hits < 255 ? hits + 1 : 255;
            const bool want_refresh = fresh && e->ttl >= 10 && hits >= 2 && fresh_until - now_s <= e->ttl / 10 &&
                                      !(w & claimed_bit);
            const uint64_t next = (w & ~uint64_t(0xFF)) | hits | (want_refresh ? claimed_bit : 0);
            if (live->word.compare_exchange_strong(w, next, std::memory_order_relaxed))
                info.prefetch = want_refresh;
        }
        if (fresh && hits >= 2 && m_h->head.load(std::memory_order_relaxed) - pos > m_arena_len / 10 * 9)
            reinsert(index_of(pos), hits);
        (fresh ? m_h->c.hits : m_h->c.stale_hits).fetch_add(1, std::memory_order_relaxed);
        return question_end + data_len;
    }
    if (!m_readonly)
        m_h->c.misses.fetch_add(1, std::memory_order_relaxed);
    return 0;
}

void cache::link(uint64_t pos, uint64_t bi, const key* k)
{
    auto* e = reinterpret_cast<entry_head*>(m_arena + pos % m_arena_len);
    auto& b = m_buckets[bi].first;
    uint32_t first = b.load(std::memory_order_acquire);
    e->next.store(first, std::memory_order_relaxed);
    e->word.store(word_of(pos), std::memory_order_release);
    // First in its bucket; until then no reader can reach it, so its next is the writer's to change.
    while (!b.compare_exchange_weak(first, index_of(pos), std::memory_order_release, std::memory_order_acquire))
        e->next.store(first, std::memory_order_relaxed);
    if (!k)
        return;
    // The copy it replaces marked gone, so a chain, a flush and a snapshot see one entry for a key.
    alignas(64) uint8_t small[small_entry];
    uint64_t newer = pos;
    uint32_t index = first;
    for (int hop = 0; index && hop < dedupe_hops; ++hop)
    {
        size_t len = 0;
        uint64_t p = 0, word = 0;
        const uint8_t* scratch = copy_entry(index, small, sizeof small, len, p, word);
        const auto* o = reinterpret_cast<const entry_head*>(scratch);
        if (len == 0 || p >= newer || o->bucket_check != static_cast<uint8_t>(bi))
            break;
        newer = p;
        index = o->next.load(std::memory_order_relaxed);
        if (!(word & dead_bit) && matches(scratch, len, *k))
        {
            mark(p, dead_bit);
            break;
        }
    }
}

bool cache::insert(const key& k, const entry_in& in, uint32_t now_s)
{
    if (!m_h || m_readonly || k.qname.empty() || k.qname.size() > max_name || k.qclass != rclass::IN ||
        in.ttl_count > 255 || in.an > 255 || in.ns > 255 || in.ar > 255 || in.status > 3)
        return false;
    const size_t body = sizeof(entry_head) + k.qname.size() + 2u * in.ttl_count + in.sections.size();
    const size_t len = round_up(body, unit);
    if (len > max_entry || len > m_arena_len / 8)
        return false;
    for (uint16_t i = 0; i < in.ttl_count; ++i)
        if (size_t(in.ttl_at[i]) + 4 > in.sections.size())
            return false;

    const uint64_t h = hash(k);
    const uint64_t bi = h & m_mask;
    const uint64_t pos = take_space(static_cast<uint32_t>(len));
    uint8_t* at = m_arena + pos % m_arena_len;
    auto* e = reinterpret_cast<entry_head*>(at);
    e->word.store(0, std::memory_order_relaxed);
    std::atomic_thread_fence(std::memory_order_release);
    e->inserted = now_s;
    e->ttl = in.ttl;
    e->stale = in.stale;
    e->units = static_cast<uint16_t>(len / unit);
    e->generation = static_cast<uint16_t>(m_h->generation.load(std::memory_order_relaxed));
    e->qtype = k.qtype;
    e->an = static_cast<uint8_t>(in.an);
    e->ns = static_cast<uint8_t>(in.ns);
    e->ar = static_cast<uint8_t>(in.ar);
    e->keylen = static_cast<uint8_t>(k.qname.size());
    e->ttl_count = static_cast<uint8_t>(in.ttl_count);
    e->flags = k.flags;
    e->view = k.view;
    e->rcode = in.rcode;
    e->bits = static_cast<uint8_t>((static_cast<uint8_t>(k.what) & 3) | (in.ad ? 4 : 0) | ((in.status & 3) << 3) |
                                   ((len - body) << 5));
    e->bucket_check = static_cast<uint8_t>(bi);
    uint8_t* p = at + sizeof(entry_head);
    std::memcpy(p, k.qname.data(), k.qname.size());
    p += k.qname.size();
    if (in.ttl_count)
        std::memcpy(p, in.ttl_at, 2u * in.ttl_count);
    p += 2u * in.ttl_count;
    std::memcpy(p, in.sections.data(), in.sections.size());
    link(pos, bi, &k);
    m_h->c.inserts.fetch_add(1, std::memory_order_relaxed);
    return true;
}

bool cache::reinsert(uint32_t index, unsigned hits)
{
    alignas(64) uint8_t scratch[max_entry];
    uint64_t pos = 0, word = 0;
    const size_t len = read_entry(index, scratch, sizeof scratch, pos, word);
    if (len == 0 || (word & dead_bit))
        return false;
    const auto* e = reinterpret_cast<const entry_head*>(scratch);
    if (sizeof(entry_head) + e->keylen + 2u * e->ttl_count > len)
        return false;
    // Its bucket found again from its key (the entry keeps only the bucket's low byte).
    const key k{std::string_view(reinterpret_cast<const char*>(scratch + sizeof(entry_head)), e->keylen), e->qtype,
                rclass::IN, e->flags, e->view, static_cast<kind>(what_of(*e))};
    const uint64_t b = hash(k) & m_mask;
    if (static_cast<uint8_t>(b) != e->bucket_check)
        return false;
    // Only the shard that marks the old copy gone writes the new one: two that both found it hot write it once.
    if (!mark(pos, dead_bit))
        return false;
    const uint64_t to = take_space(static_cast<uint32_t>(len));
    uint8_t* at = m_arena + to % m_arena_len;
    auto* fresh = reinterpret_cast<entry_head*>(at);
    fresh->word.store(0, std::memory_order_relaxed);
    std::atomic_thread_fence(std::memory_order_release);
    std::memcpy(at + sizeof(std::atomic<uint64_t>), scratch + sizeof(std::atomic<uint64_t>),
                len - sizeof(std::atomic<uint64_t>));
    link(to, b, nullptr);
    // Half its hits go with it, so an entry hit once long ago does not stay for ever.
    mark(to, hits / 2);
    m_h->c.reinserted.fetch_add(1, std::memory_order_relaxed);
    return true;
}

namespace
{

constexpr char snap_magic[8] = {'S', 'K', 'D', 'N', 'S', 'C', 'S', '1'};
constexpr uint32_t snap_version = 1;

template <class T>
void put(std::string& o, T v)
{
    o.append(reinterpret_cast<const char*>(&v), sizeof v);
}

template <class T>
bool take(std::string_view& in, T& v)
{
    if (in.size() < sizeof v)
        return false;
    std::memcpy(&v, in.data(), sizeof v);
    in.remove_prefix(sizeof v);
    return true;
}

// A record's fixed fields, in this machine's byte order: the file never leaves it.
struct snap_fields
{
    uint32_t fresh_left, stale_left;
    uint8_t  what, flags, view, rcode, ad, status;
    uint16_t qtype, qclass, keylen, an, ns, ar, ttl_count;
    uint32_t data_len;
};

}   // namespace

std::string cache::snapshot(uint32_t now_s, int64_t wall_s) const
{
    std::string out;
    if (!m_h)
        return out;
    out.append(snap_magic, sizeof snap_magic);
    put(out, snap_version);
    put(out, wall_s);
    const size_t count_at = out.size();
    put(out, uint32_t{0});
    uint32_t count = 0;
    const auto generation = static_cast<uint16_t>(m_h->generation.load(std::memory_order_relaxed));
    std::vector<uint8_t> scratch(max_entry);
    // A chain's records written oldest first, so the restore that inserts them in turn leaves the newest first again.
    std::vector<std::string> chain;
    for (uint64_t i = 0; i <= m_mask; ++i)
    {
        chain.clear();
        uint64_t newer = std::numeric_limits<uint64_t>::max();
        uint32_t index = m_buckets[i].first.load(std::memory_order_acquire);
        for (int hop = 0; index && hop < max_hops; ++hop)
        {
            uint64_t pos = 0, word = 0;
            const size_t len = read_entry(index, scratch.data(), scratch.size(), pos, word);
            const auto* e = reinterpret_cast<const entry_head*>(scratch.data());
            if (len == 0 || pos >= newer || e->bucket_check != static_cast<uint8_t>(i))
                break;
            newer = pos;
            index = e->next.load(std::memory_order_relaxed);
            const size_t data_len = data_len_of(*e);
            const uint32_t fresh_until = e->inserted + e->ttl, stale_until = fresh_until + e->stale;
            if ((word & dead_bit) || e->generation != generation ||
                sizeof(entry_head) + e->keylen + 2u * e->ttl_count + data_len > len || stale_until <= now_s)
                continue;
            const uint8_t* name = scratch.data() + sizeof(entry_head);
            const uint8_t* offs = name + e->keylen;
            std::string data(reinterpret_cast<const char*>(offs + 2u * e->ttl_count), data_len);
            // Every TTL as a client would be told it now.
            const uint32_t elapsed = now_s > e->inserted ? now_s - e->inserted : 0;
            bool whole = true;
            for (uint16_t k = 0; k < e->ttl_count; ++k)
            {
                uint16_t at = 0;
                std::memcpy(&at, offs + 2 * k, 2);
                if (size_t(at) + 4 > data.size())
                {
                    whole = false;
                    break;
                }
                auto* t = reinterpret_cast<uint8_t*>(data.data()) + at;
                const uint32_t orig = rd32(t);
                wr32(t, orig > elapsed ? orig - elapsed : 0);
            }
            if (!whole)
                continue;
            snap_fields f{};
            f.fresh_left = fresh_until > now_s ? fresh_until - now_s : 0;
            f.stale_left = stale_until - std::max(now_s, fresh_until);
            f.what = what_of(*e);
            f.flags = e->flags;
            f.view = e->view;
            f.rcode = e->rcode;
            f.ad = ad_of(*e) ? 1 : 0;
            f.status = status_of(*e);
            f.qtype = e->qtype;
            f.qclass = rclass::IN;
            f.keylen = e->keylen;
            f.an = e->an;
            f.ns = e->ns;
            f.ar = e->ar;
            f.ttl_count = e->ttl_count;
            f.data_len = static_cast<uint32_t>(data_len);
            std::string rec;
            put(rec, f);
            rec.append(reinterpret_cast<const char*>(name), e->keylen);
            rec.append(reinterpret_cast<const char*>(offs), 2u * e->ttl_count);
            rec += data;
            chain.push_back(std::move(rec));
        }
        for (auto it = chain.rbegin(); it != chain.rend(); ++it)
        {
            out += *it;
            ++count;
        }
    }
    std::memcpy(out.data() + count_at, &count, sizeof count);
    put(out, crc::crc32c(static_cast<const void*>(out.data()), out.size()));
    return out;
}

long cache::restore(std::string_view data, uint32_t now_s, int64_t wall_s)
{
    if (!m_h || m_readonly || data.size() < sizeof snap_magic + 4 + 8 + 4 + 4 ||
        std::memcmp(data.data(), snap_magic, sizeof snap_magic) != 0)
        return -1;
    uint32_t sum = 0;
    std::memcpy(&sum, data.data() + data.size() - 4, 4);
    if (crc::crc32c(static_cast<const void*>(data.data()), data.size() - 4) != sum)
        return -1;
    std::string_view in = data.substr(sizeof snap_magic, data.size() - sizeof snap_magic - 4);
    uint32_t version = 0, count = 0;
    int64_t written = 0;
    if (!take(in, version) || version != snap_version || !take(in, written) || !take(in, count))
        return -1;
    // A clock set back counts as no time gone; one far ahead leaves nothing, and so does a time before 1970, which no
    // snapshot was written at (and whose distance from now may not be representable).
    const int64_t gone = written < 0 ? std::numeric_limits<int64_t>::max() : wall_s > written ? wall_s - written : 0;
    long kept = 0;
    std::vector<uint16_t> ttl_at;
    for (uint32_t i = 0; i < count; ++i)
    {
        snap_fields f{};
        if (!take(in, f) || in.size() < size_t(f.keylen) + 2u * f.ttl_count + f.data_len || f.keylen == 0 ||
            f.keylen > max_name)
            return kept;
        const std::string_view name = in.substr(0, f.keylen);
        ttl_at.resize(f.ttl_count);
        if (f.ttl_count)
            std::memcpy(ttl_at.data(), in.data() + f.keylen, 2u * f.ttl_count);
        std::string sections(in.substr(f.keylen + 2u * f.ttl_count, f.data_len));
        in.remove_prefix(f.keylen + 2u * f.ttl_count + f.data_len);
        const int64_t life = int64_t(f.fresh_left) + f.stale_left;
        if (gone >= life)
            continue;   // past what it may be served stale for: not brought back
        const uint32_t fresh = f.fresh_left > gone ? static_cast<uint32_t>(f.fresh_left - gone) : 0;
        const uint32_t stale = static_cast<uint32_t>(life - gone) - fresh;
        bool whole = true;
        for (uint16_t at : ttl_at)
        {
            if (size_t(at) + 4 > sections.size())
            {
                whole = false;
                break;
            }
            auto* t = reinterpret_cast<uint8_t*>(sections.data()) + at;
            const uint32_t left = rd32(t);
            wr32(t, left > gone ? static_cast<uint32_t>(left - gone) : 0);
        }
        if (!whole)
            continue;
        entry_in e;
        e.rcode = f.rcode;
        e.ad = f.ad != 0;
        e.status = f.status;
        e.an = f.an;
        e.ns = f.ns;
        e.ar = f.ar;
        e.sections = sections;
        e.ttl_at = ttl_at.data();
        e.ttl_count = f.ttl_count;
        e.ttl = fresh;
        e.stale = stale;
        const key k{name, f.qtype, f.qclass, f.flags, f.view, static_cast<kind>(f.what)};
        if (insert(k, e, now_s))
            ++kept;
    }
    return kept;
}

void cache::flush_all()
{
    if (!m_h || m_readonly)
        return;
    m_h->generation.fetch_add(1, std::memory_order_acq_rel);
    m_h->c.flushed.fetch_add(1, std::memory_order_relaxed);
}

void cache::flush_name(std::string_view qname)
{
    flush_where(qname, false);
}

void cache::flush_below(std::string_view zone)
{
    flush_where(zone, true);
}

void cache::flush_where(std::string_view qname, bool below)
{
    if (!m_h || m_readonly)
        return;
    std::vector<uint8_t> scratch(max_entry);
    for (uint64_t i = 0; i <= m_mask; ++i)
    {
        uint64_t newer = std::numeric_limits<uint64_t>::max();
        uint32_t index = m_buckets[i].first.load(std::memory_order_acquire);
        for (int hop = 0; index && hop < max_hops; ++hop)
        {
            uint64_t pos = 0, word = 0;
            const size_t len = read_entry(index, scratch.data(), scratch.size(), pos, word);
            const auto* e = reinterpret_cast<const entry_head*>(scratch.data());
            if (len == 0 || pos >= newer || e->bucket_check != static_cast<uint8_t>(i))
                break;
            newer = pos;
            index = e->next.load(std::memory_order_relaxed);
            if (sizeof(entry_head) + e->keylen > len)
                continue;
            const std::string_view name(reinterpret_cast<const char*>(scratch.data()) + sizeof(entry_head), e->keylen);
            if (below ? is_subdomain(name, qname) : name == qname)
                mark(pos, dead_bit);
        }
    }
    m_h->c.flushed.fetch_add(1, std::memory_order_relaxed);
}

}   // namespace socketley::dns
