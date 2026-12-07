#pragma once
// A database's buffer pool (plan sqldb_P61 8.3): frames of 8 KiB over its page file, as many as --cache gives it,
// the pages the trees read and the fresh ones a bundle builds.  A page not in memory is read through the ring and
// checked (CRC and structure) before anyone sees it; a fresh page is dirty until a checkpoint writes it at its own
// number, which no published root on the disk reaches yet (8.3a), so it may be written early without harm.
// Nothing is evicted inside page() or fresh(), since a bundle being applied holds views into old pages; trim() does
// it between operations, clean pages first by a clock.
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include "db_btree.h"
#include "db_pages.h"
#include "db_shared.h"

namespace socketley
{
class file_io;
}

namespace socketley::sql::db
{

class buffer_pool final : public page_source
{
public:
    explicit buffer_pool(size_t cache_bytes);
    ~buffer_pool() override;
    buffer_pool(const buffer_pool&) = delete;
    buffer_pool& operator=(const buffer_pool&) = delete;

    // The page file at `path`, its first `pages` pages in use (the checkpoint's count), `free` the free ones among
    // them; with `io` reads and writes go through the ring, else they are done at once.
    bool open(const std::string& path, uint32_t pages, std::vector<page_no> free, socketley::file_io* io,
              std::string& why);
    void close();
    // The ring from here on (recovery reads before it).
    void set_io(socketley::file_io* io) { m_io = io; }
    // Frames from `shared` from here on, where other shards read the pages (null: this process's own).
    void share(shared_pages* shared) { m_shared = shared; }

    // ── page_source ──────────────────────────────────────────────────────────
    const char* page(page_no p) override;
    char* fresh(page_no& p) override;
    void replaced(page_no p) override;

    // A frame for a load's page (db_bulk.h): as fresh(), but no bundle's, so take_fresh() leaves it out.
    char* fresh_load(page_no& p);
    // Pages a recovered log says a load's commit holds, taken out of the free ones (the file grown to reach them).
    void reserve(const std::vector<page_no>& pages);

    // A page brought in: `done(ok)` once it is in memory and checked, false with the reason for a page that does not
    // read or check (a disk error, which refuses the database).  Several asks for one page share one read.
    void fetch(page_no p, std::function<void(bool ok, const std::string& why)> done);

    // The pages the last bundle replaced, for versions::publish, and the ones it made.
    std::vector<page_no> take_replaced();
    std::vector<page_no> take_fresh();
    // The pages an apply not yet finished made: no root reaches them yet.
    const std::vector<page_no>& made() const { return m_fresh; }
    // Pages free to reuse (versions::collect's); their frames, if any, go too.
    void release(const std::vector<page_no>& pages);

    // ── the checkpoint's side ────────────────────────────────────────────────
    // The fresh pages not yet on the disk, sorted.
    std::vector<page_no> dirty() const;
    // `p` written at its place; `done(ok)` then.  A page gone meanwhile (released) is no error.
    void write(page_no p, std::function<void(bool ok)> done);
    // The file synced: `done(ok)`.
    void sync(std::function<void(bool ok)> done);
    // The writeback of pages `first` to `last` begun on the ring, so the sync after them finds them on their way.
    void write_out(page_no first, page_no last);
    // The free pages and the file's length in pages, as the checkpoint records them.
    std::vector<page_no> free_pages() const { return m_free; }
    // The free pages at the file's end given up: the file holds the pages up to the last one in use from here on,
    // which the next checkpoint records; answers the new length in pages.
    uint32_t cut_tail();
    // The file cut to its length in pages, once a checkpoint recorded it; false where the disk refused.
    bool truncate_file();
    size_t free_count() const { return m_free.size(); }
    uint32_t file_pages() const { return m_file_pages; }

    // Clean pages evicted until the frames are within the bound (or `to`, below it); answers how many dirty ones stand
    // over it (the checkpoint's to write).
    size_t trim() { return trim(m_bound); }
    size_t trim(size_t to);

    size_t resident() const { return m_map.size(); }
    size_t dirty_count() const { return m_dirty; }
    size_t frames_bound() const { return m_bound; }
    uint64_t reads() const { return m_reads; }
    // Pages found in memory when asked for (pg_stat_database's blks_hit).
    uint64_t hits() const { return m_hits; }
    // Pages whose read is on its way or waits for one, each with what waits for it.
    size_t loading() const { return m_loading.size(); }
    // At most this many page reads are in the ring at once, each in a frame of its own; a page asked past them waits
    // its turn, so a caller that wants many pages at once (an apply's missing leaves) holds no frame per page.
    static constexpr size_t max_reads = 256;
    size_t reads_out() const { return m_reads_out; }
    uint64_t evictions() const { return m_evictions; }
    // The bytes of heap frames (those past the region) given back since the last call.
    uint64_t take_heap_freed() { return std::exchange(m_heap_freed, 0); }
    // Writes in the ring now, and those waiting for one of them to end.
    size_t writes_out() const { return m_writes_out; }
    size_t writes_waiting() const
    {
        size_t n = m_write_wait.size();
        for (const auto& [p, q] : m_page_after)
            n += q.size();
        return n;
    }
    // At most this many page writes are in the ring at once, far below its completion queue.
    static constexpr size_t max_writes = 256;
    // A writer that makes pages faster than the disk takes them is held while the dirty ones stand half the bound over
    // it with writes on their way; when_caught_up() calls `then` once they are down to a quarter over, or no write is
    // left to wait for, so dirty pages no write was asked for never hold anyone.
    bool held_back() const
    {
        return m_dirty > m_bound + m_bound / 2 && (m_writes_out != 0 || !m_write_wait.empty());
    }
    void when_caught_up(std::function<void()> then);

private:
    struct frame
    {
        alignas(64) char bytes[page_size];
    };
    static constexpr uint32_t no_frame = UINT32_MAX;
    struct slot
    {
        std::unique_ptr<frame> f;   // a frame from the heap, when the region's ran out
        char* bytes{nullptr};
        uint32_t shared{no_frame};
        uint32_t own{no_frame};     // a frame of the pool's own region
        bool dirty{false};
        bool referenced{false};
    };
    slot* find(page_no p);
    char* take(page_no& p);
    // A frame for a page, the shared region's while it has one; shown() maps it there once its bytes are in.
    void give_frame(slot& s);
    // `on_disk`: its bytes are the page file's, which a shard without a frame of it reads there itself.
    void shown(page_no p, const slot& s, bool on_disk);
    // A page's frame given back: unmapped, and a shared one reused once no other shard can still be reading it.
    void drop_frame(page_no p, const slot& s);
    bool read_now(page_no p, std::string& why);
    void start_read(page_no p);
    bool write_now(page_no p);
    void pump_writes();
    void release_held();

    size_t m_bound;
    uint64_t m_heap_freed{0};
    int m_fd{-1};
    std::string m_path;
    socketley::file_io* m_io{nullptr};
    std::unordered_map<page_no, slot> m_map;
    std::vector<page_no> m_clock;      // the resident pages in the order the hand walks them
    size_t m_hand{0};
    std::vector<page_no> m_free;       // free page numbers, a min-heap: the lowest taken first
    std::vector<page_no> m_replaced, m_fresh;
    uint32_t m_file_pages{0};          // pages the file may hold; a fresh page past them extends it
    size_t m_dirty{0};
    std::unordered_map<page_no, std::vector<std::function<void(bool, const std::string&)>>> m_loading;
    size_t m_reads_out{0};
    std::deque<page_no> m_read_wait;
    size_t m_writes_out{0};
    bool m_pumping{false};
    std::deque<std::pair<page_no, std::function<void()>>> m_write_wait;
    // One write of a page in the ring at a time: the ring orders no writes, so a later one of the same page (a fresh
    // page changed after an early write) waits here for the one before it, or the older bytes could land last.
    std::unordered_set<page_no> m_writing;
    std::unordered_map<page_no, std::vector<std::function<void(bool)>>> m_queued;   // asked for, not yet sent
    std::unordered_map<page_no, std::deque<std::function<void()>>> m_page_after;
    std::vector<std::function<void()>> m_held;
    std::shared_ptr<bool> m_alive{std::make_shared<bool>(true)};
    uint64_t m_reads{0}, m_evictions{0}, m_hits{0};
    shared_pages* m_shared{nullptr};
    std::deque<std::pair<uint32_t, uint64_t>> m_retired;   // shared frames and the epoch they wait out
    uint32_t m_next_frame{0};
    // Without shared frames, the bound's frames in a mapping of their own: in the heap they kept it from shrinking.
    char* m_region{nullptr};
    bool m_region_tried{false};
    uint32_t m_region_next{0};
    std::vector<uint32_t> m_region_free;
};

}   // namespace socketley::sql::db
