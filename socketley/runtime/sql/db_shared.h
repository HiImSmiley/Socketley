#pragma once
// The pages of a database that its other shards read (plan sqldb_P61 8.3a, 13.x): the owner's frames, a table from page
// number to frame and the published root, in one memfd that only the owner writes, but for each reading shard's slot.
// A page published is never changed in its frame; a frame is reused only once no shard reads at an older epoch.
#include <algorithm>
#include <atomic>
#include <cstdint>
#include <map>
#include <memory>
#include <span>
#include <string>
#include <unordered_map>
#include <vector>

#include "../../shared/ipc/memfd_region.h"
#include "db_btree.h"
#include "db_pages.h"
#include "db_store.h"

namespace socketley::sql::db
{

class shared_pages
{
public:
    static constexpr uint32_t max_shards = 64;
    // Pages a database read by other shards may have (2 TiB); the table is sparse, so it costs what it holds.
    static constexpr uint64_t table_entries = uint64_t{1} << 28;
    // A table entry of a page the owner holds outside the region, which another shard cannot read.
    static constexpr uint32_t owner_only = UINT32_MAX;

    // What another shard reads of a published state.
    struct published
    {
        root r{};
        uint64_t version{0};
        uint64_t catalog_gen{0};
        uint64_t schema_gen{0};   // moved by catalog changes but statistics
    };

    shared_pages() = default;
    ~shared_pages();
    shared_pages(const shared_pages&) = delete;
    shared_pages& operator=(const shared_pages&) = delete;

    // The owner's region with room for `frames` frames; false with `why`.
    bool create(uint32_t frames, std::string& why);
    // Another shard's view of the owner's region behind `fd`, which this takes; false with `why`.
    bool attach(int fd, std::string& why);
    int fd() const { return m_fd; }
    bool ready() const { return m_head != nullptr; }
    // A pidfd on the owner that made the region, -1 once that process has ended: nothing publishes to it after.
    int open_owner() const;
    uint32_t frames() const { return m_frames; }

    // ── the owner ────────────────────────────────────────────────────────────
    char* frame(uint32_t f) const { return m_base + m_frames_off + size_t{f} * page_size; }
    // `p` readable in frame `f` (owner_only: held elsewhere), before any root that reaches it is published.
    void map_page(page_no p, uint32_t f) { table()[p].store(f == owner_only ? f : f + 1, std::memory_order_release); }
    void unmap_page(page_no p) { table()[p].store(0, std::memory_order_release); }
    // The tag a frame unmapped before this call waits under; it is free again once quiet_since(tag).
    uint64_t retire() { return m_head->epoch.fetch_add(1, std::memory_order_seq_cst) + 1; }
    bool quiet_since(uint64_t tag) const;
    void publish(const root& r, uint64_t version, uint64_t catalog_gen, uint64_t schema_gen);
    // The oldest version another shard reads (0 for none), which keeps the pages it reaches.
    uint64_t oldest_pin() const;

    // ── partitions over the shards (plan P3), from any shard ─────────────────
    // A statement takes its own and its participants' snapshots while no commit over several shards is under way:
    // false (nothing held) while one is; true holds off the next one until part_read_done().
    bool part_read_begin()
    {
        slot& me = m_head->slots[m_self];
        me.part_readers.fetch_add(1, std::memory_order_seq_cst);
        if (part_sum(&slot::part_commits) == 0)
            return true;
        me.part_readers.fetch_sub(1, std::memory_order_seq_cst);
        return false;
    }
    void part_read_done() { m_head->slots[m_self].part_readers.fetch_sub(1, std::memory_order_seq_cst); }
    // A commit over several shards begins: new readers wait, and it goes on once part_quiet() says none reads.
    void part_commit_begin() { m_head->slots[m_self].part_commits.fetch_add(1, std::memory_order_seq_cst); }
    bool part_quiet() const { return part_sum(&slot::part_readers) == 0; }
    void part_commit_done() { m_head->slots[m_self].part_commits.fetch_sub(1, std::memory_order_seq_cst); }
    // This process is shard `s`: what an earlier process of that shard held in its slot died with it.
    void be_shard(uint32_t s)
    {
        m_self = s;
        take_slot(s);
        m_head->slots[s].part_readers.store(0, std::memory_order_seq_cst);
        m_head->slots[s].part_commits.store(0, std::memory_order_seq_cst);
    }

    // Shard `s` writes its slot from now on: the owner's scans, which stop past the highest slot taken, see it.
    void take_slot(uint32_t s)
    {
        for (uint32_t n = m_head->slots_used.load(std::memory_order_seq_cst);
             n <= s && !m_head->slots_used.compare_exchange_weak(n, s + 1, std::memory_order_seq_cst);)
        {
        }
    }

    // The slots the owner's scans read: one past the highest shard that took one.
    uint32_t slots_used() const { return static_cast<uint32_t>(used_slots().size()); }

    // ── another shard ────────────────────────────────────────────────────────
    published read_root() const;
    // This shard's oldest version read (0: none), stored before the root it read is checked again.
    void set_pin(uint32_t shard, uint64_t version)
    {
        m_head->slots[shard].pinned.store(version, std::memory_order_seq_cst);
    }
    // The epoch frames are retired under now.
    uint64_t epoch_now() const { return m_head->epoch.load(std::memory_order_seq_cst); }
    // This shard reads frames from epoch `e` on (0: none): frames retired after it are not reused meanwhile.
    void set_active(uint32_t shard, uint64_t e)
    {
        m_head->slots[shard].active.store(e, std::memory_order_seq_cst);
        std::atomic_thread_fence(std::memory_order_seq_cst);
    }
    // The page in its frame, null when the owner holds it nowhere (it is on the disk), and `owner_held` when the
    // owner holds it where this shard cannot read it.
    const char* lookup(page_no p, bool& owner_held) const
    {
        owner_held = false;
        if (p >= table_entries)
            return nullptr;
        const uint32_t e = table()[p].load(std::memory_order_acquire);
        if (e == owner_only)
        {
            owner_held = true;
            return nullptr;
        }
        return e == 0 || e > m_frames ? nullptr : frame(e - 1);
    }

private:
    struct alignas(64) slot
    {
        std::atomic<uint64_t> pinned{0};
        std::atomic<uint64_t> active{0};
        std::atomic<uint32_t> part_readers{0};   // plan P3: this shard's statements taking their participants' snapshots
        std::atomic<uint32_t> part_commits{0};   // and its commits over several shards under way
    };
    struct header
    {
        uint64_t magic;
        uint32_t frames;
        int32_t owner_pid;
        char owner_identity[96];   // process_identity() of owner_pid
        std::atomic<uint64_t> seq;
        std::atomic<uint64_t> catalog_page, commit_ts, lsn, version, catalog_gen, schema_gen;
        std::atomic<uint64_t> epoch;
        std::atomic<uint32_t> slots_used;   // one past the highest shard that took a slot: the scans stop there
        slot slots[max_shards];
    };
    std::span<const slot> used_slots() const
    {
        return {m_head->slots, std::min<uint32_t>(m_head->slots_used.load(std::memory_order_seq_cst), max_shards)};
    }
    uint32_t part_sum(std::atomic<uint32_t> slot::*f) const
    {
        uint32_t n = 0;
        for (const slot& s : used_slots())
            n += (s.*f).load(std::memory_order_seq_cst);
        return n;
    }
    static constexpr uint64_t magic_v1 = 0x34474150534c4b53ull;   // "SKLSPAG4"
    static constexpr size_t head_bytes = 64u << 10;
    static size_t bytes_for(uint32_t frames)
    {
        return head_bytes + table_entries * sizeof(uint32_t) + size_t{frames} * page_size;
    }
    std::atomic<uint32_t>* table() const { return reinterpret_cast<std::atomic<uint32_t>*>(m_base + head_bytes); }

    int m_fd{-1};
    char* m_base{nullptr};
    size_t m_len{0};
    header* m_head{nullptr};
    uint32_t m_frames{0};
    uint32_t m_self{0};   // this process's shard, its slot
    size_t m_frames_off{head_bytes + table_entries * sizeof(uint32_t)};
};

// Another shard's reading of the owner's pages: the published roots it pins and the frames it reads in place.  A page
// the owner holds nowhere is read from the page file into a copy of this shard's own, kept while a version that read
// it is pinned here (a page number is reused only once no shard pins a version that reaches it).
class shared_reader final : public page_source
{
public:
    // `data_fd` is the page file, which this takes.
    shared_reader(shared_pages& sh, int data_fd, uint32_t shard) : m_sh(sh), m_fd(data_fd), m_shard(shard)
    {
        m_sh.take_slot(shard);
    }
    ~shared_reader() override;
    shared_reader(const shared_reader&) = delete;
    shared_reader& operator=(const shared_reader&) = delete;

    // The newest published state, pinned until give_back(version); false while the owner has published none.
    bool take(shared_pages::published& out);
    // `v`, which another shard took and keeps pinned until this call returned (a fragment of its query), pinned here
    // too until give_back(v.version); false for no version.
    bool take_at(const shared_pages::published& v);
    void give_back(uint64_t version);
    // The version the next page() calls read for.
    void reading(uint64_t version) { m_version = version; }
    size_t pinned() const { return m_pins.size(); }

    // ── page_source ──────────────────────────────────────────────────────────
    // Never null but for a page the owner holds where this shard cannot read it (owner_held()) or one that does not
    // read (error()).
    const char* page(page_no p) override;
    char* fresh(page_no&) override { return nullptr; }
    void replaced(page_no) override {}

    // The last null page() was one the owner holds outside the shared frames, taken back by asking.
    bool owner_held() { return std::exchange(m_owner_held, false); }
    const std::string& error() const { return m_error; }
    // Pages read from the file since the last call, which the owner is asked to bring into the shared frames.
    std::vector<page_no> take_warm() { return std::exchange(m_warm, {}); }
    uint64_t file_reads() const { return m_file_reads; }

private:
    void floor_moved();

    struct pin
    {
        uint32_t count{0};
        uint64_t epoch{0};   // the epoch of its first take, from which its frames are read
    };
    struct copy
    {
        std::unique_ptr<char[]> bytes;
        uint64_t tag{0};     // the newest pinned version that read it
    };
    shared_pages& m_sh;
    int m_fd;
    uint32_t m_shard;
    std::map<uint64_t, pin> m_pins;
    std::unordered_map<page_no, copy> m_copies;
    uint64_t m_version{0};
    bool m_owner_held{false};
    std::string m_error;
    std::vector<page_no> m_warm;
    uint64_t m_file_reads{0};
};

}   // namespace socketley::sql::db
