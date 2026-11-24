#pragma once
// The names of each bucket's objects in a search index per bucket and shard, <dir>/.search/<bucket>/<shard>/, so the
// web interface's search finds a file or folder by a part of its name without listing the bucket.  Only the shard
// that owns a key writes it: each key whose latest version this shard put in place or took away is written with the
// next batch, built on a thread of its own, and after a start every bucket's index is brought up to the keys the
// shard holds, a page a turn, which fills in a store made before the index.  A bucket's index answers only once
// that walk is done; until then its searches list the bucket as before.
#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "object_store.h"
#include "../../shared/loop/hash_pool.h"
#include "../../shared/search/index.h"

namespace socketley::storage
{

// The hits one shard gives for one bucket: files with their latest version (objects) and folders (prefixes, each
// ending in '/'), each holding the text in its own name, the first in key order; truncated where it had more.
struct name_hits
{
    bool      ready{false};
    list_page page;
};

// Whether the last part of a key, or a folder's own name, holds `folded` (ASCII letters in lower case), ASCII
// letters of either case alike.
bool name_holds(std::string_view name, std::string_view folded);

class name_index
{
public:
    // Off where `wanted` is false (no --search-builtin) or SOCKETLEY_STORAGE_SEARCH_INDEX=0.
    name_index(object_store& store, file_io& io, bool wanted);
    ~name_index();
    name_index(const name_index&) = delete;
    name_index& operator=(const name_index&) = delete;

    // Whether names are indexed at all, which SOCKETLEY_STORAGE_SEARCH_INDEX=0 turns off for a test to compare.
    bool enabled() const { return m_on; }
    // Opens every bucket's index and brings it up to this shard's keys, after the store is open.
    void start();
    // Begins nothing more, and has the work under way give up where it can; the first step of a runtime's stop.
    void quiesce();
    // The thread ends; what it was building is let go, to be built again after the next start.
    void stop(event_loop& loop);
    // A key whose latest version this shard put in place or took away.
    void changed(const std::string& bucket, const std::string& key);
    // A bucket this shard let go of, whose index goes with it.
    void forget(const std::string& bucket);
    // Every bucket's index made again from this shard's keys: each taken away and opened anew, then walked; until a
    // bucket's walk is done its searches list it as before.  How many buckets.
    size_t reindex();

    // A search of `buckets` for names holding `folded`, at most `limit` hits in all, the buckets in the order given.
    static std::string encode_query(std::string_view folded, uint32_t limit, const std::vector<std::string>& buckets);
    // This shard's hits for a query, `reply` told the answer once (empty for a request it cannot read).
    void answer(std::string_view request, std::function<void(std::string)> reply);
    // An answer read back, one entry per bucket asked; false for one that is not an answer to `n` buckets.
    static bool decode_answer(std::string_view reply, size_t n, std::vector<name_hits>& out);

    // The names this shard's indexes hold, and the buckets whose index does not answer yet.
    uint64_t indexed() const;
    uint64_t unready() const;
    // The buckets a search this shard took was answered for from the indexes.
    void note_answered() { ++m_answered; }
    uint64_t answered() const { return m_answered; }
    // The batches written to the indexes.
    uint64_t batches() const { return m_batches; }

private:
    struct bucket_ix
    {
        uint64_t gen{0};
        std::unique_ptr<search::index> ix;
        std::shared_ptr<const search::view> now;
        bool busy{false};       // the index is out on the thread
        bool broken{false};     // it could not be opened or written, so the bucket is listed until the next start
        bool ready{false};      // the walk after the start is done and written
        bool walked{false};     // the walk is done, its last batch maybe not yet written
        bool walking{false};
        bool from_start{true};
        std::string walk_after;
        // The names the index held when it was opened that neither the walk nor a change has met yet, by id.
        std::unordered_map<uint64_t, uint64_t> unseen;
        std::unordered_set<std::string> dirty;
        int64_t first_dirty_ms{0};
        std::vector<search::write_op> batch;
    };

    std::string dir_of(const std::string& bucket) const;
    bucket_ix& state(const std::string& bucket);
    void schedule();
    void pump();
    void open(const std::string& name, bucket_ix& b);
    void walk(const std::string& name, bucket_ix& b);
    void commit(const std::string& name, bucket_ix& b);
    void put(bucket_ix& b, const std::string& key, const object_meta* m);
    bool live(const std::string& name, uint64_t gen) const;

    object_store& m_store;
    file_io&      m_io;
    hash_pool     m_pool{2};
    bool          m_timer{false};
    bool          m_on{false};
    bool          m_started{false};
    bool          m_scheduled{false};
    uint64_t      m_gen{0};
    uint64_t      m_answered{0};
    uint64_t      m_batches{0};
    std::unordered_map<std::string, bucket_ix> m_buckets;
    // The buckets with something to do: an index to open, keys to walk or changes to write.
    std::unordered_set<std::string> m_work;
    std::shared_ptr<bool> m_alive{std::make_shared<bool>(true)};
    std::shared_ptr<std::atomic<bool>> m_stopping{std::make_shared<std::atomic<bool>>(false)};
};

}   // namespace socketley::storage
