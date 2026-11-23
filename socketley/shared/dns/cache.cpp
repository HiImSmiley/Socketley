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
constexpr uint32_t format_version = 1;
constexpr uint32_t shard_slots = 64;
constexpr size_t   slots_per_bucket = 7;
constexpr size_t   align = 64;
// One bucket for every this many bytes of arena: seven slots for a kilobyte of entries of 150 bytes and up.
constexpr size_t   arena_per_bucket = 1024;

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
    // The bucket each shard is writing, plus one, so the next process at that index can release a dead one's.
    alignas(64) std::atomic<uint32_t> held[shard_slots];
};

struct alignas(64) cache::bucket
{
    std::atomic<uint64_t> version;
    uint64_t reserved;
    struct slot
    {
        std::atomic<uint32_t> tag;
        std::atomic<uint32_t> until;   // when the entry stops being worth anything, stale time included
        // The entry's ring position in 64-byte units, its hits and whether a shard claimed its refresh: one word, so
        // a reader counts a hit by compare-and-swap and never writes into an arena a writer may have reused.
        std::atomic<uint64_t> word;
    } slots[slots_per_bucket];
};

namespace
{

constexpr uint64_t word_of(uint64_t pos) { return pos / align << 16; }
constexpr uint64_t pos_of(uint64_t word) { return (word >> 16) * align; }
constexpr unsigned hits_of(uint64_t word) { return (word >> 8) & 0xFF; }
constexpr uint64_t claimed_bit = 1;

struct entry_head
{
    std::atomic<uint64_t> stamp;   // its position plus one once written whole
    uint32_t len;                  // the whole entry, this head included
    uint32_t generation;
    uint32_t inserted;
    uint32_t fresh_until;
    uint32_t stale_until;
    uint32_t ttl;
    uint32_t data_len;
    uint8_t  what;
    uint8_t  flags;
    uint8_t  view;
    uint8_t  rcode;
    uint8_t  ad;
    uint8_t  status;
    uint8_t  reserved;
    uint16_t qtype, qclass;
    uint16_t keylen;
    uint16_t an, ns, ar;
    uint16_t ttl_count;
};
static_assert(sizeof(entry_head) <= 64);

}   // namespace

uint32_t cache::now()
{
    timespec ts{};
    ::clock_gettime(CLOCK_MONOTONIC_COARSE, &ts);
    return static_cast<uint32_t>(ts.tv_sec);
}

size_t cache::region_size(size_t maxmemory)
{
    const size_t arena = round_up(std::max<size_t>(maxmemory, 1u << 20), align);
    size_t buckets = 1;
    while (buckets * arena_per_bucket < arena)
        buckets <<= 1;
    return sizeof(header) + buckets * sizeof(bucket) + arena;
}

bool cache::format(void* base, size_t len)
{
    static_assert(sizeof(bucket) == 128);
    // A region is a mapping, page-aligned as the header's type says; anything else is not one.
    if (!base || reinterpret_cast<uintptr_t>(base) % alignof(header) ||
        len < sizeof(header) + sizeof(bucket) + (1u << 20))
        return false;
    // The largest power of two of buckets that leaves an arena of about arena_per_bucket bytes each.
    uint32_t bits = 0;
    while ((sizeof(header) + (size_t(2) << bits) * (sizeof(bucket) + arena_per_bucket)) <= len)
        ++bits;
    const size_t buckets = size_t(1) << bits;
    const size_t arena = (len - sizeof(header) - buckets * sizeof(bucket)) / align * align;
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
    auto* b = reinterpret_cast<bucket*>(static_cast<uint8_t*>(base) + sizeof(header));
    for (size_t i = 0; i < buckets; ++i)
        new (&b[i]) bucket{};
    // Positions start one ring in, so a slot's zero is never a position an entry can have.
    h->head.store(arena, std::memory_order_relaxed);
    h->magic.store(magic_value, std::memory_order_release);
    return true;
}

bool cache::attach_readonly(const void* base, size_t len)
{
    m_h = nullptr;
    if (!base || reinterpret_cast<uintptr_t>(base) % alignof(header))
        return false;
    auto* h = static_cast<header*>(const_cast<void*>(base));
    if (len < sizeof(header) || h->magic.load(std::memory_order_acquire) != magic_value ||
        h->version != format_version || h->total_len != len || h->bucket_bits > 40)
        return false;
    const size_t buckets = size_t(1) << h->bucket_bits;
    if (sizeof(header) + buckets * sizeof(bucket) + h->arena_len > len || h->arena_len % align)
        return false;
    m_h = h;
    m_buckets = reinterpret_cast<bucket*>(static_cast<uint8_t*>(const_cast<void*>(base)) + sizeof(header));
    m_arena = static_cast<uint8_t*>(const_cast<void*>(base)) + sizeof(header) + buckets * sizeof(bucket);
    m_arena_len = h->arena_len;
    m_mask = buckets - 1;
    m_shard = 0;
    m_readonly = true;
    return true;
}

bool cache::attach(void* base, size_t len, uint32_t shard)
{
    m_h = nullptr;
    if (!base || reinterpret_cast<uintptr_t>(base) % alignof(header))
        return false;
    auto* h = static_cast<header*>(base);
    if (len < sizeof(header) || h->magic.load(std::memory_order_acquire) != magic_value ||
        h->version != format_version || h->total_len != len || h->bucket_bits > 40 || shard >= shard_slots)
        return false;
    const size_t buckets = size_t(1) << h->bucket_bits;
    if (sizeof(header) + buckets * sizeof(bucket) + h->arena_len > len || h->arena_len % align)
        return false;
    m_h = h;
    m_buckets = reinterpret_cast<bucket*>(static_cast<uint8_t*>(base) + sizeof(header));
    m_arena = static_cast<uint8_t*>(base) + sizeof(header) + buckets * sizeof(bucket);
    m_arena_len = h->arena_len;
    m_mask = buckets - 1;
    m_shard = shard;
    // A process at this index before us died between taking a bucket and giving it back.
    if (const uint32_t was = h->held[shard].exchange(0); was != 0 && was - 1 <= m_mask)
    {
        auto& v = m_buckets[was - 1].version;
        const uint64_t now = v.load(std::memory_order_relaxed);
        if (now & 1)
            v.store(now + 1, std::memory_order_release);
    }
    return true;
}

bool cache::claim_restore()
{
    uint32_t none = 0;
    return m_h && m_h->restore_claimed.compare_exchange_strong(none, 1, std::memory_order_acq_rel);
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

bool cache::lock(bucket& b)
{
    uint64_t v = b.version.load(std::memory_order_relaxed);
    if (v & 1)
        return false;
    m_h->held[m_shard].store(static_cast<uint32_t>(&b - m_buckets) + 1, std::memory_order_relaxed);
    if (!b.version.compare_exchange_strong(v, v + 1, std::memory_order_acquire, std::memory_order_relaxed))
    {
        m_h->held[m_shard].store(0, std::memory_order_relaxed);
        return false;
    }
    // The slots' stores come after the odd word, on a CPU that reorders stores too.
    std::atomic_thread_fence(std::memory_order_release);
    return true;
}

void cache::unlock(bucket& b)
{
    b.version.fetch_add(1, std::memory_order_release);
    m_h->held[m_shard].store(0, std::memory_order_relaxed);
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

size_t cache::read_entry(uint64_t pos, uint8_t* scratch, size_t cap, uint32_t* need) const
{
    if (pos % align || pos < m_arena_len)
        return 0;
    const uint64_t head = m_h->head.load(std::memory_order_acquire);
    if (pos >= head || head > pos + m_arena_len)
        return 0;
    const auto* e = reinterpret_cast<const entry_head*>(m_arena + pos % m_arena_len);
    if (e->stamp.load(std::memory_order_acquire) != pos + 1)
        return 0;
    const uint32_t len = e->len;
    if (len < sizeof(entry_head) || pos % m_arena_len + len > m_arena_len)
        return 0;
    if (len > cap)
    {
        if (need)
            *need = len;
        return 0;
    }
    std::memcpy(scratch, e, len);
    std::atomic_thread_fence(std::memory_order_acquire);
    if (e->stamp.load(std::memory_order_relaxed) != pos + 1 ||
        m_h->head.load(std::memory_order_relaxed) > pos + m_arena_len)
        return 0;
    return len;
}

const uint8_t* cache::copy_entry(uint64_t pos, uint8_t* small, size_t small_cap, size_t& len) const
{
    uint32_t need = 0;
    len = read_entry(pos, small, small_cap, &need);
    if (len || need == 0)
        return small;
    thread_local std::unique_ptr<uint8_t[]> big;
    if (!big)
        big = std::make_unique_for_overwrite<uint8_t[]>(max_entry);
    len = read_entry(pos, big.get(), max_entry);
    return big.get();
}

size_t cache::lookup(const key& k, uint8_t* out, size_t question_end, size_t cap, uint32_t now_s, hit_info& info,
                     bool allow_stale)
{
    info = hit_info{};
    if (!m_h || question_end < header_len || question_end > cap)
        return 0;
    const uint64_t h = hash(k);
    bucket& b = m_buckets[h & m_mask];
    const uint32_t tag = static_cast<uint32_t>(h >> 32) | 1u;

    struct candidate
    {
        bucket::slot* slot;
        uint64_t word;
    } candidates[slots_per_bucket];
    size_t n = 0;
    for (int attempt = 0; attempt < 3; ++attempt)
    {
        n = 0;
        const uint64_t v1 = b.version.load(std::memory_order_acquire);
        if (v1 & 1)
            continue;
        for (auto& s : b.slots)
            if (s.tag.load(std::memory_order_relaxed) == tag && s.until.load(std::memory_order_relaxed) >= now_s)
                candidates[n++] = {&s, s.word.load(std::memory_order_relaxed)};
        std::atomic_thread_fence(std::memory_order_acquire);
        if (b.version.load(std::memory_order_relaxed) == v1)
            break;
        n = 0;
    }

    alignas(64) uint8_t small[small_entry];
    for (size_t c = 0; c < n; ++c)
    {
        const uint64_t pos = pos_of(candidates[c].word);
        size_t len = 0;
        const uint8_t* scratch = copy_entry(pos, small, sizeof small, len);
        if (len == 0)
        {
            if (!m_readonly)
                m_h->c.torn.fetch_add(1, std::memory_order_relaxed);
            continue;
        }
        const auto* e = reinterpret_cast<const entry_head*>(scratch);
        const size_t fixed = sizeof(entry_head);
        if (e->generation != m_h->generation.load(std::memory_order_relaxed) ||
            static_cast<uint8_t>(k.what) != e->what || e->flags != k.flags || e->view != k.view ||
            e->qtype != k.qtype || e->qclass != k.qclass || e->keylen != k.qname.size() ||
            fixed + e->keylen + 2u * e->ttl_count + e->data_len > len ||
            std::memcmp(scratch + fixed, k.qname.data(), e->keylen) != 0)
            continue;
        const bool fresh = now_s < e->fresh_until;
        if (!fresh && (!allow_stale || now_s >= e->stale_until))
            continue;
        if (question_end + e->data_len > cap)
        {
            info.too_large = true;
            info.how = fresh ? found::fresh : found::stale;
            info.rcode = e->rcode;
            info.ad = e->ad != 0;
            info.status = e->status;
            return 0;
        }
        const uint8_t* offs = scratch + fixed + e->keylen;
        const uint8_t* data = offs + 2u * e->ttl_count;
        std::memcpy(out + question_end, data, e->data_len);
        const uint32_t elapsed = now_s > e->inserted ? now_s - e->inserted : 0;
        for (uint16_t i = 0; i < e->ttl_count; ++i)
        {
            uint16_t at = 0;
            std::memcpy(&at, offs + 2 * i, 2);
            if (size_t(at) + 4 > e->data_len)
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
        info.ad = e->ad != 0;
        info.status = e->status;
        info.ttl_left = fresh ? e->fresh_until - now_s : 0;
        info.an = e->an;
        info.ns = e->ns;
        info.ar = e->ar;

        // A reader of the region alone writes nothing into it.
        if (m_readonly)
            return question_end + e->data_len;
        // A hit counted and, in the last tenth of an entry worth refreshing, the refresh claimed for one shard alone;
        // a slot rewritten meanwhile fails the swap and is left as it is.
        uint64_t w = candidates[c].word;
        const unsigned hits = hits_of(w) < 255 ? hits_of(w) + 1 : 255;
        const bool want_refresh = fresh && e->ttl >= 10 && hits >= 2 && e->fresh_until - now_s <= e->ttl / 10 &&
                                  !(w & claimed_bit);
        const uint64_t next = (w & ~uint64_t(0xFF00)) | uint64_t(hits) << 8 | (want_refresh ? claimed_bit : 0);
        if (candidates[c].slot->word.compare_exchange_strong(w, next, std::memory_order_relaxed))
            info.prefetch = want_refresh;
        if (fresh && hits >= 2 && m_h->head.load(std::memory_order_relaxed) - pos > m_arena_len / 10 * 9)
            reinsert(pos);
        (fresh ? m_h->c.hits : m_h->c.stale_hits).fetch_add(1, std::memory_order_relaxed);
        return question_end + e->data_len;
    }
    if (!m_readonly)
        m_h->c.misses.fetch_add(1, std::memory_order_relaxed);
    return 0;
}

bool cache::insert(const key& k, const entry_in& in, uint32_t now_s)
{
    if (!m_h || k.qname.empty() || k.qname.size() > max_name)
        return false;
    const size_t body = sizeof(entry_head) + k.qname.size() + 2u * in.ttl_count + in.sections.size();
    const size_t len = round_up(body, align);
    if (len > max_entry || len > m_arena_len / 8)
        return false;
    for (uint16_t i = 0; i < in.ttl_count; ++i)
        if (size_t(in.ttl_at[i]) + 4 > in.sections.size())
            return false;

    const uint64_t pos = take_space(static_cast<uint32_t>(len));
    uint8_t* at = m_arena + pos % m_arena_len;
    auto* e = reinterpret_cast<entry_head*>(at);
    e->stamp.store(0, std::memory_order_relaxed);
    std::atomic_thread_fence(std::memory_order_release);
    e->len = static_cast<uint32_t>(len);
    e->generation = m_h->generation.load(std::memory_order_relaxed);
    e->inserted = now_s;
    e->ttl = in.ttl;
    e->fresh_until = now_s + in.ttl;
    e->stale_until = now_s + in.ttl + in.stale;
    e->data_len = static_cast<uint32_t>(in.sections.size());
    e->what = static_cast<uint8_t>(k.what);
    e->flags = k.flags;
    e->view = k.view;
    e->rcode = in.rcode;
    e->ad = in.ad ? 1 : 0;
    e->status = in.status;
    e->reserved = 0;
    e->qtype = k.qtype;
    e->qclass = k.qclass;
    e->keylen = static_cast<uint16_t>(k.qname.size());
    e->an = in.an;
    e->ns = in.ns;
    e->ar = in.ar;
    e->ttl_count = in.ttl_count;
    uint8_t* p = at + sizeof(entry_head);
    std::memcpy(p, k.qname.data(), k.qname.size());
    p += k.qname.size();
    if (in.ttl_count)
        std::memcpy(p, in.ttl_at, 2u * in.ttl_count);
    p += 2u * in.ttl_count;
    std::memcpy(p, in.sections.data(), in.sections.size());
    e->stamp.store(pos + 1, std::memory_order_release);

    const uint64_t h = hash(k);
    bucket& b = m_buckets[h & m_mask];
    if (!lock(b))
    {
        m_h->c.insert_skipped.fetch_add(1, std::memory_order_relaxed);
        return false;
    }
    const uint32_t tag = static_cast<uint32_t>(h >> 32) | 1u;
    const uint64_t head = m_h->head.load(std::memory_order_relaxed);
    bucket::slot* pick = nullptr;
    for (auto& s : b.slots)
        if (s.tag.load(std::memory_order_relaxed) == tag)
        {
            // The same tag is the same key but once in four billion: the newer answer replaces the older.
            pick = &s;
            break;
        }
    // A slot that holds nothing living, else the one hit least and, among those, written longest ago.
    if (!pick)
        for (auto& s : b.slots)
        {
            const uint64_t w = s.word.load(std::memory_order_relaxed);
            if (s.tag.load(std::memory_order_relaxed) == 0 || s.until.load(std::memory_order_relaxed) < now_s ||
                head > pos_of(w) + m_arena_len)
            {
                pick = &s;
                break;
            }
            const uint64_t pw = pick ? pick->word.load(std::memory_order_relaxed) : 0;
            if (!pick || hits_of(w) < hits_of(pw) || (hits_of(w) == hits_of(pw) && pos_of(w) < pos_of(pw)))
                pick = &s;
        }
    pick->tag.store(tag, std::memory_order_relaxed);
    pick->until.store(e->stale_until, std::memory_order_relaxed);
    pick->word.store(word_of(pos), std::memory_order_relaxed);
    unlock(b);
    m_h->c.inserts.fetch_add(1, std::memory_order_relaxed);
    return true;
}

bool cache::reinsert(uint64_t pos)
{
    alignas(64) uint8_t scratch[max_entry];
    const size_t len = read_entry(pos, scratch, sizeof scratch);
    if (len == 0)
        return false;
    const auto* e = reinterpret_cast<const entry_head*>(scratch);
    if (sizeof(entry_head) + e->keylen + 2u * e->ttl_count + e->data_len > len)
        return false;
    const uint8_t* name = scratch + sizeof(entry_head);
    key k{std::string_view(reinterpret_cast<const char*>(name), e->keylen), e->qtype, e->qclass, e->flags, e->view,
          static_cast<kind>(e->what)};
    const uint64_t h = hash(k);
    bucket& b = m_buckets[h & m_mask];
    if (!lock(b))
        return false;
    const uint32_t tag = static_cast<uint32_t>(h >> 32) | 1u;
    bucket::slot* slot = nullptr;
    for (auto& s : b.slots)
        if (s.tag.load(std::memory_order_relaxed) == tag && pos_of(s.word.load(std::memory_order_relaxed)) == pos)
            slot = &s;
    if (!slot)
    {
        unlock(b);
        return false;
    }
    const uint64_t to = take_space(static_cast<uint32_t>(len));
    uint8_t* at = m_arena + to % m_arena_len;
    auto* fresh = reinterpret_cast<entry_head*>(at);
    fresh->stamp.store(0, std::memory_order_relaxed);
    std::atomic_thread_fence(std::memory_order_release);
    std::memcpy(at + sizeof(std::atomic<uint64_t>), scratch + sizeof(std::atomic<uint64_t>),
                len - sizeof(std::atomic<uint64_t>));
    fresh->stamp.store(to + 1, std::memory_order_release);
    // Half its hits go with it, so an entry hit once long ago does not stay for ever.
    const uint64_t was = slot->word.load(std::memory_order_relaxed);
    slot->word.store(word_of(to) | uint64_t(hits_of(was) / 2) << 8, std::memory_order_relaxed);
    unlock(b);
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
    const uint32_t generation = m_h->generation.load(std::memory_order_relaxed);
    alignas(64) uint8_t scratch[max_entry];
    for (uint64_t i = 0; i <= m_mask; ++i)
        for (const auto& s : m_buckets[i].slots)
        {
            if (s.tag.load(std::memory_order_relaxed) == 0 || s.until.load(std::memory_order_relaxed) <= now_s)
                continue;
            const size_t len = read_entry(pos_of(s.word.load(std::memory_order_relaxed)), scratch, sizeof scratch);
            if (len == 0)
                continue;
            const auto* e = reinterpret_cast<const entry_head*>(scratch);
            if (e->generation != generation || sizeof(entry_head) + e->keylen + 2u * e->ttl_count + e->data_len > len ||
                e->stale_until <= now_s)
                continue;
            const uint8_t* name = scratch + sizeof(entry_head);
            const uint8_t* offs = name + e->keylen;
            std::string data(reinterpret_cast<const char*>(offs + 2u * e->ttl_count), e->data_len);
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
            f.fresh_left = e->fresh_until > now_s ? e->fresh_until - now_s : 0;
            f.stale_left = e->stale_until - std::max(now_s, e->fresh_until);
            f.what = e->what;
            f.flags = e->flags;
            f.view = e->view;
            f.rcode = e->rcode;
            f.ad = e->ad;
            f.status = e->status;
            f.qtype = e->qtype;
            f.qclass = e->qclass;
            f.keylen = e->keylen;
            f.an = e->an;
            f.ns = e->ns;
            f.ar = e->ar;
            f.ttl_count = e->ttl_count;
            f.data_len = e->data_len;
            put(out, f);
            out.append(reinterpret_cast<const char*>(name), e->keylen);
            out.append(reinterpret_cast<const char*>(offs), 2u * e->ttl_count);
            out += data;
            ++count;
        }
    std::memcpy(out.data() + count_at, &count, sizeof count);
    put(out, crc::crc32c(static_cast<const void*>(out.data()), out.size()));
    return out;
}

long cache::restore(std::string_view data, uint32_t now_s, int64_t wall_s)
{
    if (!m_h || data.size() < sizeof snap_magic + 4 + 8 + 4 + 4 ||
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
    if (!m_h)
        return;
    m_h->generation.fetch_add(1, std::memory_order_acq_rel);
    m_h->c.flushed.fetch_add(1, std::memory_order_relaxed);
}

void cache::flush_name(std::string_view qname)
{
    if (!m_h)
        return;
    alignas(64) uint8_t scratch[max_entry];
    for (uint64_t i = 0; i <= m_mask; ++i)
    {
        bucket& b = m_buckets[i];
        if (!lock(b))
            continue;
        for (auto& s : b.slots)
        {
            if (s.tag.load(std::memory_order_relaxed) == 0)
                continue;
            const size_t len = read_entry(pos_of(s.word.load(std::memory_order_relaxed)), scratch, sizeof scratch);
            const auto* e = reinterpret_cast<const entry_head*>(scratch);
            if (len == 0 || (e->keylen == qname.size() && sizeof(entry_head) + e->keylen <= len &&
                             std::memcmp(scratch + sizeof(entry_head), qname.data(), qname.size()) == 0))
            {
                s.tag.store(0, std::memory_order_relaxed);
                s.until.store(0, std::memory_order_relaxed);
            }
        }
        unlock(b);
    }
    m_h->c.flushed.fetch_add(1, std::memory_order_relaxed);
}

}   // namespace socketley::dns
