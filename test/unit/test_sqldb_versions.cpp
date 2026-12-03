// runtime/sql/db_versions: a page a version replaced is freed only when no older version is pinned and the durable
// checkpoint is past it; the retained count is the version store's size.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <algorithm>
#include <vector>

#include "runtime/sql/db_versions.h"

namespace db = socketley::sql::db;

namespace
{

std::vector<db::page_no> collected(db::versions& v)
{
    std::vector<db::page_no> out;
    v.collect(out);
    std::sort(out.begin(), out.end());
    return out;
}

db::root at(uint64_t ts) { return db::root{1, ts, ts * 10}; }

}   // namespace

TEST_CASE("without readers a replaced page waits for the checkpoint past its version, then is free")
{
    db::versions v(at(1));
    CHECK(v.current_version() == 1);
    const uint64_t v2 = v.publish(at(2), {10, 11});
    CHECK(v2 == 2);
    CHECK(v.retained_pages() == 2);
    CHECK(collected(v).empty());   // the durable checkpoint (none yet) may still reach them
    v.checkpointed(1);
    CHECK(collected(v).empty());   // version 1's checkpoint reaches them
    v.checkpointed(2);
    CHECK(collected(v) == std::vector<db::page_no>{10, 11});
    CHECK(v.retained_pages() == 0);
}

TEST_CASE("a pinned reader keeps every page replaced after its version, not before")
{
    db::versions v(at(1));
    v.checkpointed(100);
    v.publish(at(2), {1});                 // version 2 replaced page 1
    const uint64_t r = v.pin();            // a reader at version 2
    CHECK(r == 2);
    CHECK(v.oldest_pinned_ts() == 2);
    v.publish(at(3), {2});                 // version 3 replaced page 2, which the reader may read
    v.publish(at(4), {3});
    // Page 1 left the tree before the reader's version: free.  Pages 2 and 3 are the reader's.
    CHECK(collected(v) == std::vector<db::page_no>{1});
    CHECK(v.retained_pages() == 2);
    const uint64_t r2 = v.pin();           // a reader at version 4 holds nothing older
    v.unpin(r);
    CHECK(collected(v) == std::vector<db::page_no>{2, 3});
    CHECK(v.oldest_pinned_version() == 4);
    v.unpin(r2);
    CHECK(v.pins() == 0);
    CHECK(v.oldest_pinned_ts() == 0);
}

TEST_CASE("two readers of one version, unpinned in any order")
{
    db::versions v(at(1));
    v.checkpointed(100);
    const uint64_t a = v.pin(), b = v.pin();
    v.publish(at(2), {7});
    v.unpin(a);
    CHECK(collected(v).empty());
    v.unpin(b);
    CHECK(collected(v) == std::vector<db::page_no>{7});
    v.unpin(b);   // once too often: nothing
    CHECK(v.pins() == 0);
}

TEST_CASE("a young page, made after every checkpoint begun, waits for the readers alone, and a checkpoint lists it")
{
    db::versions v(at(1));
    v.publish(at(2), {10}, {20, 21});      // version 2 replaced page 10 (on the disk's path) and young pages 20, 21
    CHECK(v.retained_pages() == 3);
    CHECK(collected(v) == std::vector<db::page_no>{20, 21});   // no checkpoint needed for them
    const uint64_t r = v.pin();            // a reader at version 2
    v.publish(at(3), {}, {22});            // version 3 replaced young page 22, which the reader may read
    CHECK(collected(v).empty());
    std::vector<db::page_no> held;
    v.held_upto(3, held);
    std::sort(held.begin(), held.end());
    CHECK(held == std::vector<db::page_no>{10, 22});   // free after a restart: the control lists both
    CHECK(v.snapshot_pages() == 1);        // page 10 waits for the checkpoint, page 22 for the reader
    v.unpin(r);
    CHECK(collected(v) == std::vector<db::page_no>{22});
    v.checkpointed(2);
    CHECK(collected(v) == std::vector<db::page_no>{10});
    CHECK(v.retained_pages() == 0);
}
