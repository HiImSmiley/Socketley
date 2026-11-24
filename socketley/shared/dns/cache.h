#pragma once
// The resolver's cache, one region of memory every shard maps (a memfd the daemon makes before it forks them and keeps
// while the runtime runs, the whole of --maxmemory), read without a lock and written without waiting. A shard the
// daemon handed no region makes one of its own share. Shard 0 alone writes it to cache.snap and reads it back.
//
//   header   magic, version, sizes, the hash key, the ring's head, counters
//   buckets  2^k words of 4 bytes, one for every 256 bytes of arena: the newest entry of the bucket's chain
//   arena    a ring of entries in 8-byte units, each a 40-byte head (the next older entry of its bucket among it),
//            its key and its answer, written once at the head and never moved
//
// A reader hashes the key to a bucket and walks its chain from the newest entry: it copies each, then checks that the
// entry still names the position it was written at, that the head has not come round to it meanwhile, that positions
// only go back in time and that the entry is of this bucket; the first match is the answer, and the first entry that
// fails a check ends the chain, since what came before it was written over first. Anything torn, stale or out of
// bounds is a miss, never a fault: the region is shared with other processes and is read as data from strangers.
//
// A writer takes space at the head with one atomic add, writes the entry, and puts it first in its bucket with a
// compare-and-swap; the copy it replaces is marked gone. Nothing is locked, so a shard that dies mid-write leaves at
// most an entry no bucket names. The index costs a cache what it holds: zeroed pages are empty buckets, and a bucket
// no question reached is a page never touched.
//
// Eviction is the ring's: the oldest entries are written over. An entry hit at least twice in the last tenth of the
// ring before it is overwritten is written again at the head, so what is asked for often stays (FIFO with
// reinsertion, the second chance of CLOCK without a hand).
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace socketley::dns
{

class cache
{
public:
    // What an entry is.
    enum class kind : uint8_t
    {
        answer = 1,      // a whole answer to a question: its three sections, counts and rcode
        delegation = 2,  // a zone's NS records in the authority section, their addresses in the additional
    };

    struct key
    {
        std::string_view qname;   // lower case wire form
        uint16_t qtype{0};
        uint16_t qclass{1};
        uint8_t  flags{0};        // DO and CD of the question, which change what an answer holds
        uint8_t  view{0};         // the client group's view, for answers that differ by who asks
        kind     what{kind::answer};
    };
    static constexpr uint8_t key_do = 1, key_cd = 2;

    // What goes in: the sections as an answer to this question holds them after its question, written by a writer
    // whose question sat at offset 12, so a compression pointer into the question still points at the same name.
    struct entry_in
    {
        uint8_t  rcode{0};
        bool     ad{false};
        uint8_t  status{0};          // the validator's verdict, kept for the log
        uint16_t an{0}, ns{0}, ar{0};
        std::string_view sections;   // the records, OPT left out
        // Where each record's TTL field is in `sections`, in record order.
        const uint16_t* ttl_at{nullptr};
        uint16_t ttl_count{0};
        uint32_t ttl{0};             // how long the entry is fresh
        uint32_t stale{0};           // how long after that it may still be served stale (RFC 8767)
    };

    enum class found : uint8_t
    {
        none,
        fresh,
        stale,   // expired but within its stale time; served only when nothing fresher comes
    };

    struct hit_info
    {
        found    how{found::none};
        uint8_t  rcode{0};
        bool     ad{false};
        uint8_t  status{0};
        uint32_t ttl_left{0};
        // The first time this entry is found in the last tenth of its life, after two hits, so one shard refreshes it.
        bool     prefetch{false};
        uint16_t an{0}, ns{0}, ar{0};
        // Found, and larger than the buffer it was asked into: nothing written, and lookup() returns 0 as for a miss,
        // so a caller that has a smaller answer to give (a truncated one) gives that rather than resolving again.
        bool     too_large{false};
    };

    struct counters
    {
        std::atomic<uint64_t> hits, stale_hits, misses, inserts, insert_skipped, torn, reinserted, flushed;
    };

    // How many bytes a region for `maxmemory` of entries takes, the index and header included.
    static size_t region_size(size_t maxmemory);

    // A fresh region over `len` zeroed bytes at `base`, which every shard then attaches; false when it is too small.
    static bool format(void* base, size_t len);

    cache() = default;
    // Attach to a formatted region as shard `shard`; false when the region is not one, or of another version or
    // size (a region of an earlier build's format among them: the cache then starts cold).
    bool attach(void* base, size_t len, uint32_t shard);
    bool attached() const { return m_h != nullptr; }
    // Attached to read alone, a region mapped without write (another runtime's view of daemon.resolver's cache):
    // lookups count nothing, claim no refresh and move nothing.
    bool attach_readonly(const void* base, size_t len);

    // The answer to `k` written to `out` (`cap` bytes) after the client's header and question, which the caller has
    // already put at out[0..question_end): counts set, each TTL the time left (30 s for a stale answer), the header's
    // rcode and AD set from the entry. Its length, 0 for none.
    size_t lookup(const key& k, uint8_t* out, size_t question_end, size_t cap, uint32_t now_s, hit_info& info,
                  bool allow_stale = true);

    // `e` kept for `k`; false when it was not (too large, more than 255 records of a section, not of class IN).
    bool insert(const key& k, const entry_in& e, uint32_t now_s);

    // The live entries written out (cache.snap): each its key and what it answers, every TTL counted down to what is
    // left, and how long it stays fresh and then stale from now. `wall_s` is this machine's clock, by which a load
    // knows how long the runtime was down.
    std::string snapshot(uint32_t now_s, int64_t wall_s) const;
    // A snapshot read back, the time since it was written taken off every entry and those whose stale time ran out
    // meanwhile left out: how many were kept, or -1 when `data` is not one (another version, cut short, a checksum
    // that does not hold).
    long restore(std::string_view data, uint32_t now_s, int64_t wall_s);
    // True for the first caller in the region's life alone, which restores a snapshot into it: a shard 0 restarted
    // while the others ran finds the region already holding what they cached since, and reads nothing on top.
    bool claim_restore();

    // Every entry forgotten, or every entry for one name (each of its types).
    void flush_all();
    void flush_name(std::string_view qname);
    // Every entry of `zone` and the names below it (lower case wire form).
    void flush_below(std::string_view zone);

    const counters* counted() const;
    uint64_t entries_bytes() const;

    // The clock every shard reads the region's times by: whole seconds since boot.
    static uint32_t now();

    static constexpr uint32_t max_entry = 65535 + 256;
    // What a lookup copies on its stack: nearly every answer's entry.
    static constexpr uint32_t small_entry = 2048;

private:
    void flush_where(std::string_view qname, bool below);
    struct header;
    struct bucket;

    // The bucket a key falls in.
    uint64_t hash(const key& k) const;
    // The entry a bucket or a chain names (its offset in units, plus one) copied to `scratch` when it is still there
    // and whole: its length, with its position and word, or 0. One larger than cap gives 0 too, its length in *need.
    size_t read_entry(uint32_t index, uint8_t* scratch, size_t cap, uint64_t& pos, uint64_t& word,
                      uint32_t* need = nullptr) const;
    // The entry copied to `small` when it fits, else to this thread's buffer of max_entry: where it went, and its
    // length in len (0: gone or torn). A lookup's frame then holds a page, not 64 KB the stack-clash probes walk
    // through on every question.
    const uint8_t* copy_entry(uint32_t index, uint8_t* small, size_t small_cap, size_t& len, uint64_t& pos,
                              uint64_t& word) const;
    // Whether the copied entry is `k`'s, under this generation.
    bool matches(const uint8_t* scratch, size_t len, const key& k) const;
    // Bits set in the word of the entry at `pos`, if it still is that entry; whether they were.
    bool mark(uint64_t pos, uint64_t bits);
    // The entry written at `pos` put first in bucket `bi`; with `k`, the older copy of that key marked gone.
    void link(uint64_t pos, uint64_t bi, const key* k);
    uint32_t index_of(uint64_t pos) const { return static_cast<uint32_t>(pos % m_arena_len / 8 + 1); }
    // Kept out of lookup, which calls it rarely, so its scratch is not lookup's frame too.
    [[gnu::noinline]] bool reinsert(uint32_t index, unsigned hits);
    uint64_t take_space(uint32_t len);

    header*  m_h{nullptr};
    bucket*  m_buckets{nullptr};
    uint8_t* m_arena{nullptr};
    uint64_t m_arena_len{0};
    uint64_t m_mask{0};
    bool m_readonly{false};
    uint32_t m_shard{0};
};

}   // namespace socketley::dns
