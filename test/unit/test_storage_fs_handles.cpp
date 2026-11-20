// The share modes between a key's opens (MS-FSA 2.1.5.1.2), as a second client meets the first's.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include "shared/storage/fs_handles.h"

using namespace socketley::fs;

TEST_CASE("a second open is refused what the first does not share, and refuses what it does not share itself")
{
    handle_table t;
    // A reader that shares reading only: another reader may come, a writer or a deleter may not.
    REQUIRE(t.admit("b/k", 1, use_read, use_read) == fs_err::ok);
    CHECK(t.admit("b/k", 2, use_read, use_all) == fs_err::ok);
    CHECK(t.admit("b/k", 3, use_write, use_all) == fs_err::sharing);
    CHECK(t.admit("b/k", 4, use_delete, use_all) == fs_err::sharing);
    // A reader that shares nothing with what is open for reading already: refused, since the first reads.
    CHECK(t.admit("b/k", 5, use_read, 0) == fs_err::sharing);
    // An open that reads, writes and deletes nothing is no party, either way.
    CHECK(t.admit("b/k", 6, 0, 0) == fs_err::ok);
    // Another key is another file.
    CHECK(t.admit("b/other", 7, use_all, 0) == fs_err::ok);
    CHECK(t.size() == 4);
    // Once the first goes, a writer comes: the second reader shares everything.
    t.release(1);
    CHECK(t.admit("b/k", 8, use_write, use_all) == fs_err::ok);
    t.release(8);
    t.release(2);
    t.release(99);
    CHECK(t.size() == 2);
}

TEST_CASE("an open's rename takes its share modes to the new name, and a shard's earlier opens are dropped")
{
    handle_table t;
    const uint64_t a = uint64_t{2} << 48 | uint64_t{7} << 32 | 1, b = uint64_t{2} << 48 | uint64_t{9} << 32 | 1;
    REQUIRE(t.admit("x", a, use_all, 0) == fs_err::ok);
    t.rename(a, "y");
    CHECK(t.admit("x", 50, use_write, use_all) == fs_err::ok);
    CHECK(t.admit("y", 51, use_read, use_all) == fs_err::sharing);
    REQUIRE(t.admit("z", b, use_all, 0) == fs_err::ok);
    // Shard 2 started again with epoch 9: what epoch 7 held goes, what epoch 9 holds stays.
    t.drop_shard(2, 9);
    CHECK(t.admit("y", 52, use_all, 0) == fs_err::ok);
    CHECK(t.admit("z", 53, use_read, use_all) == fs_err::sharing);
}

TEST_CASE("DesiredAccess as the uses it asks for")
{
    CHECK(uses_of_access(0x00120089, false) == use_read);                  // FILE_GENERIC_READ
    CHECK(uses_of_access(0x00120196, false) == use_write);                 // FILE_GENERIC_WRITE
    CHECK(uses_of_access(0x00010000, false) == use_delete);                // DELETE
    CHECK(uses_of_access(0x80000000, false) == use_read);                  // GENERIC_READ
    CHECK(uses_of_access(0x10000000, false) == use_all);                   // GENERIC_ALL
    CHECK(uses_of_access(0x02000000, true) == use_all);                    // MAXIMUM_ALLOWED where it may write
    CHECK(uses_of_access(0x02000000, false) == use_read);
    CHECK(uses_of_access(0x00000080, false) == 0);                         // FILE_READ_ATTRIBUTES alone
}

TEST_CASE("byte-range locks: exclusive over any, shared over another's exclusive, given up with the open")
{
    handle_table t;
    REQUIRE(t.admit("b/k", 1, use_read | use_write, use_all) == fs_err::ok);
    REQUIRE(t.admit("b/k", 2, use_read | use_write, use_all) == fs_err::ok);
    std::string key;
    REQUIRE(t.lock(1, {{0, 10, true}}, key) == fs_err::ok);
    CHECK(key == "b/k");
    CHECK(t.lock(2, {{9, 1, false}}, key) == fs_err::lock_conflict);
    CHECK(t.lock(2, {{10, 5, true}}, key) == fs_err::ok);
    // An exclusive lock meets even its own open's; a shared one stacks on its own open's exclusive one.
    CHECK(t.lock(1, {{0, 1, true}}, key) == fs_err::lock_conflict);
    CHECK(t.lock(1, {{0, 1, false}}, key) == fs_err::ok);
    // All or none.
    CHECK(t.lock(2, {{100, 1, true}, {5, 1, true}}, key) == fs_err::lock_conflict);
    CHECK(t.lock(1, {{100, 1, true}}, key) == fs_err::ok);
    // MS-FSA 2.1.4.10: a range of no length at X meets a lock holding bytes X - 1 and X, none past its end, and
    // {0, 0} meets nothing.
    CHECK(t.lock(2, {{5, 0, true}}, key) == fs_err::lock_conflict);
    CHECK(t.lock(2, {{0, 0, true}}, key) == fs_err::ok);
    CHECK(t.lock(2, {{30, 0, true}}, key) == fs_err::ok);
    CHECK(t.lock(99, {{0, 1, true}}, key) == fs_err::stale);

    const auto& held = t.ranges_of("b/k");
    CHECK(held.size() == 6);
    // Reads: another's exclusive lock alone; writes: any lock but the writer's own exclusive one.
    CHECK(range_blocked(held, 2, 0, 1, false));
    CHECK_FALSE(range_blocked(held, 1, 0, 1, false));
    CHECK_FALSE(range_blocked(held, 1, 1, 9, true));
    CHECK(range_blocked(held, 1, 0, 1, true));
    CHECK_FALSE(range_blocked(held, 2, 20, 5, true));
    CHECK_FALSE(range_blocked(held, 2, 0, 0, true));
    CHECK_FALSE(range_blocked(held, 2, 5, 0, false));
    // Another's lock of no length at 30 blocks an access holding bytes 29 and 30, not one of byte 30 alone.
    CHECK(range_blocked(held, 1, 29, 2, false));
    CHECK_FALSE(range_blocked(held, 1, 30, 1, false));

    // Unlocks name a range as it was locked; the ones before a refused one are given up.
    CHECK(t.unlock(1, {{100, 1, false}, {0, 3, false}}, key) == fs_err::not_locked);
    CHECK(t.lock(2, {{100, 1, true}}, key) == fs_err::ok);
    // The wire form every shard is told.
    std::string k2;
    std::vector<range_lock> back;
    REQUIRE(decode_ranges(encode_ranges("b/k", t.ranges_of("b/k")), k2, back));
    CHECK(k2 == "b/k");
    CHECK(back == t.ranges_of("b/k"));
    CHECK_FALSE(decode_ranges(encode_ranges("b/k", t.ranges_of("b/k")) + "x", k2, back));
    // A rename takes the open's locks along; the release of an open gives up every one of its locks.
    CHECK(t.rename(2, "b/new") == std::vector<std::string>{"b/k", "b/new"});
    CHECK(t.ranges_of("b/new").size() == 4);
    CHECK(t.release(1) == std::vector<std::string>{"b/k"});
    CHECK(t.ranges_of("b/k").empty());
    CHECK(t.drop_shard(0, 1) == std::vector<std::string>{"b/new"});
    CHECK(t.locked_keys().empty());
}
