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
    std::vector<lease_entry> leases_back;
    const std::vector<lease_entry> leases{{"guid-and-key", cache_read | cache_handle}};
    REQUIRE(decode_state(encode_state("b/k", t.ranges_of("b/k"), leases), k2, back, leases_back));
    CHECK(k2 == "b/k");
    CHECK(back == t.ranges_of("b/k"));
    CHECK(leases_back == leases);
    CHECK_FALSE(decode_state(encode_state("b/k", t.ranges_of("b/k"), leases) + "x", k2, back, leases_back));
    // A rename takes the open's locks along; the release of an open gives up every one of its locks.
    CHECK(t.rename(2, "b/new") == std::vector<std::string>{"b/k", "b/new"});
    CHECK(t.ranges_of("b/new").size() == 4);
    CHECK(t.release(1) == std::vector<std::string>{"b/k"});
    CHECK(t.ranges_of("b/k").empty());
    CHECK(t.drop_shard(0, 1) == std::vector<std::string>{"b/new"});
    CHECK(t.locked_keys().empty());
}

namespace
{

open_ask asking(uint32_t uses, uint32_t shares, std::string lease = {}, uint32_t want = 0)
{
    open_ask a;
    a.uses = uses;
    a.shares = shares;
    a.lease.key = std::move(lease);
    a.lease.want = want;
    return a;
}
constexpr uint32_t R = cache_read, H = cache_handle, W = cache_write;

}   // namespace

TEST_CASE("leases: granted alone, broken for a second client in stages, waited for, acknowledged and timed out")
{
    handle_table t;
    t.grant_handles(true);
    open_got got;
    std::vector<lease_break> br;
    // Alone, a client caches all it asks; an open of attributes only beside it breaks nothing and takes no W.
    REQUIRE(t.admit("b/k", 1, asking(use_read | use_write, use_all, "L1", R | H | W), 0, got, br) == fs_err::ok);
    CHECK(got.lease_state == (R | H | W));
    CHECK(got.epoch == 1);
    REQUIRE(t.admit("b/k", 2, asking(0, use_all), 0, got, br) == fs_err::ok);
    CHECK(br.empty());
    // A second client that reads: L1 loses W, and the open waits for the acknowledgment.
    CHECK(t.admit("b/k", 3, asking(use_read, use_all, "L2", R | H), 0, got, br) == fs_err::breaking);
    REQUIRE(br.size() == 1);
    CHECK(br[0].open == 1);
    CHECK(br[0].from == (R | H | W));
    CHECK(br[0].to == (R | H));
    CHECK(br[0].ack);
    // Asked again while the break goes on: it waits, and nothing more is told.
    br.clear();
    CHECK(t.admit("b/k", 3, asking(use_read, use_all, "L2", R | H), 0, got, br) == fs_err::breaking);
    CHECK(br.empty());
    // The same lease's own open goes on, told the break is in progress.
    REQUIRE(t.admit("b/k", 4, asking(use_read, use_all, "L1", R | H | W), 0, got, br) == fs_err::ok);
    CHECK(got.breaking);
    std::string key;
    std::vector<lease_break> acked;   // what an acknowledgment breaks on (none here)
    // An acknowledgment of more than the break leaves is refused; the right one ends it.
    CHECK(t.ack(1, "L1", R | H | W, key, 0, acked) == fs_err::not_supported);
    REQUIRE(t.ack(1, "L1", R | H, key, 0, acked) == fs_err::ok);
    CHECK(t.ack(1, "L1", R | H, key, 0, acked) == fs_err::stale);
    REQUIRE(t.admit("b/k", 3, asking(use_read, use_all, "L2", R | H), 0, got, br) == fs_err::ok);
    CHECK(got.lease_state == (R | H));
    // A write through L2 breaks L1's reads (MS-FSA 2.1.4.12, WRITE), and handles alone are no state of a file's lease
    // (MS-SMB2 3.3.1.4), so to none; RH is no read-only lease, so the break asks for an acknowledgment (MS-SMB2
    // 3.3.4.7), which the write does not wait for (MS-SMB2 3.3.1.4).
    br = t.written("b/k", "L2", 0);
    REQUIRE(br.size() == 1);
    CHECK(br[0].to == 0);
    CHECK(br[0].ack);
    // A read-only lease's break asks for none.
    handle_table v;
    v.grant_handles(true);
    REQUIRE(v.admit("b/r", 1, asking(use_read, use_all, "L1", R), 0, got, br) == fs_err::ok);
    br = v.written("b/r", "L2", 0);
    REQUIRE(br.size() == 1);
    CHECK_FALSE(br[0].ack);
    CHECK(v.leases_of("b/r") == std::vector<lease_entry>{{"L1", 0, false}});
    // A key leased on one file is no lease on another.
    CHECK(t.admit("b/other", 5, asking(use_read, use_all, "L1", R), 0, got, br) == fs_err::lease_elsewhere);

    // An overwrite breaks reads and writes (MS-FSA 2.1.4.12, OPEN with OVERWRITE), handles alone being none (MS-SMB2
    // 3.3.1.4), and a break nobody acknowledges ends as none after 35 s (MS-SMB2 3.3.6.5).
    handle_table u;
    u.grant_handles(true);
    REQUIRE(u.admit("b/x", 1, asking(use_read | use_write, use_all, "L1", R | H | W), 0, got, br) == fs_err::ok);
    br.clear();
    open_ask over = asking(use_write, use_all);
    over.overwrite = true;
    CHECK(u.admit("b/x", 2, over, 1000, got, br) == fs_err::breaking);
    REQUIRE(br.size() == 1);
    CHECK(br[0].to == 0);
    CHECK(u.expire(1000 + break_wait_ms - 1).empty());
    CHECK(u.expire(1000 + break_wait_ms) == std::vector<std::string>{"b/x"});
    CHECK(u.admit("b/x", 2, over, 1000 + break_wait_ms, got, br) == fs_err::ok);
    CHECK(u.leases_of("b/x") == std::vector<lease_entry>{{"L1", 0, false}});
}

TEST_CASE("leases: an upgrade is had whole or not at all, a share-mode conflict breaks handles, oplocks in levels")
{
    handle_table t;
    t.grant_handles(true);
    open_got got;
    std::vector<lease_break> br;
    REQUIRE(t.admit("b/k", 1, asking(use_read, use_all, "L1", R | H), 0, got, br) == fs_err::ok);
    // RH asked as RW is no superset: RH stays; RWH is, and is had while nobody else holds the file.
    REQUIRE(t.admit("b/k", 2, asking(use_read, use_all, "L1", R | W), 0, got, br) == fs_err::ok);
    CHECK(got.lease_state == (R | H));
    REQUIRE(t.admit("b/k", 3, asking(use_read, use_all, "L1", R | H | W), 0, got, br) == fs_err::ok);
    CHECK(got.lease_state == (R | H | W));
    CHECK(got.epoch == 2);
    for (uint64_t id : {1, 2, 3})
        t.release(id);
    CHECK(t.leases_of("b/k").empty());

    // A client caching handles, with an open that shares nothing: the newcomer's sharing conflict breaks its
    // handles (MS-FSA 2.1.5.1.2, OPEN_BREAK_H), waits, and is a sharing violation once they are given up and the
    // open stays.
    REQUIRE(t.admit("b/k", 4, asking(use_read, 0, "L1", R | H), 0, got, br) == fs_err::ok);
    br.clear();
    CHECK(t.admit("b/k", 5, asking(use_read, use_all), 0, got, br) == fs_err::breaking);
    REQUIRE(br.size() == 1);
    CHECK(br[0].to == R);
    std::string key;
    std::vector<lease_break> acked;   // what an acknowledgment breaks on (none here)
    REQUIRE(t.ack(4, "L1", R, key, 0, acked) == fs_err::ok);
    br.clear();
    CHECK(t.admit("b/k", 5, asking(use_read, use_all), 0, got, br) == fs_err::sharing);
    CHECK(br.empty());
    t.release(4);

    // A batch oplock is broken to level II by any open (MS-FSA 2.1.5.1.2); a write by the holder then breaks its own
    // level II to none, as Windows does.
    open_ask batch = asking(use_read | use_write, use_all, "o1", R | W | H);
    batch.lease.level_only = true;
    REQUIRE(t.admit("b/k", 6, batch, 0, got, br) == fs_err::ok);
    CHECK(got.lease_state == (R | W | H));
    br.clear();
    CHECK(t.admit("b/k", 7, asking(use_read, use_all), 0, got, br) == fs_err::breaking);
    REQUIRE(br.size() == 1);
    CHECK(br[0].to == R);
    REQUIRE(t.ack(6, "o1", R, key, 0, acked) == fs_err::ok);
    REQUIRE(t.admit("b/k", 7, asking(use_read, use_all), 0, got, br) == fs_err::ok);
    CHECK(breaks_on_write(t.leases_of("b/k"), "o1"));
    br = t.written("b/k", "o1", 0);
    REQUIRE(br.size() == 1);
    CHECK(br[0].to == 0);
}

TEST_CASE("an open is told which other shards' opens of the file write, whose writes are committed for it first")
{
    handle_table t;
    open_got got;
    std::vector<lease_break> br;
    const uint64_t s1 = uint64_t{1} << 48, s2 = uint64_t{2} << 48;
    REQUIRE(t.admit("b/k", s1 | 1, asking(use_read | use_write, use_all), 0, got, br) == fs_err::ok);
    REQUIRE(t.admit("b/k", s1 | 2, asking(use_read, use_all), 0, got, br) == fs_err::ok);
    // The writer on its own shard shares its staging with the newcomer there: nothing to commit.
    CHECK(got.flush.empty());
    // A reader of another shard has the writer's writes committed first; a reader is nobody's to commit.
    REQUIRE(t.admit("b/k", s2 | 1, asking(use_read, use_all), 0, got, br) == fs_err::ok);
    CHECK(got.flush == std::vector<uint64_t>{s1 | 1});
    // An open of attributes alone still sees the size as committed.
    REQUIRE(t.admit("b/k", s2 | 2, asking(0, use_all), 0, got, br) == fs_err::ok);
    CHECK(got.flush == std::vector<uint64_t>{s1 | 1});
}

TEST_CASE("handle caching off: a lease asked RWH is RW, a batch oplock exclusive; a folder with an open is no rename")
{
    handle_table t;
    t.grant_handles(false);
    open_got got;
    std::vector<lease_break> br;
    REQUIRE(t.admit("b/k", 1, asking(use_read | use_write, use_all, "L1", R | H | W), 0, got, br) == fs_err::ok);
    CHECK(got.lease_state == (R | W));
    open_ask batch = asking(use_read | use_write, use_all, "o1", R | W | H);
    batch.lease.level_only = true;
    REQUIRE(t.admit("b/j", 2, batch, 0, got, br) == fs_err::ok);
    CHECK(got.lease_state == (R | W));
    // A folder with a file open under it, even one opened for attributes alone, is renamed by nobody
    // (MS-FSA 2.1.5.15.12).
    REQUIRE(t.admit("b/d/f", 3, asking(0, use_all), 0, got, br) == fs_err::ok);
    CHECK(t.rename_under("b/d/") == fs_err::access);
    CHECK(t.rename_under("b/e/") == fs_err::ok);
}

TEST_CASE("handle caching by default; a file's rename breaks the handles other leases cache, never the renamer's")
{
    handle_table t;
    open_got got;
    std::vector<lease_break> br;
    REQUIRE(t.admit("b/k", 1, asking(use_read, use_all, "L1", R | H), 0, got, br) == fs_err::ok);
    CHECK(got.lease_state == (R | H));
    REQUIRE(t.admit("b/k", 2, asking(use_read | use_delete, use_all, "L2", R | H), 0, got, br) == fs_err::ok);
    // L2 renames: L1 gives its handles up, and the rename waits for that; L2's own lease is not broken.
    br.clear();
    CHECK(t.renaming("b/k", "L2", 0, br) == fs_err::breaking);
    REQUIRE(br.size() == 1);
    CHECK(br[0].key == "L1");
    CHECK(br[0].to == R);
    CHECK(br[0].ack);
    br.clear();
    CHECK(t.renaming("b/k", "L2", 0, br) == fs_err::breaking);
    CHECK(br.empty());
    std::string key;
    std::vector<lease_break> acked;   // what an acknowledgment breaks on (none here)
    REQUIRE(t.ack(1, "L1", R, key, 0, acked) == fs_err::ok);
    CHECK(t.renaming("b/k", "L2", 0, br) == fs_err::ok);
    CHECK(t.leases_of("b/k") == std::vector<lease_entry>{{"L1", R, false}, {"L2", R | H, false}});
    // And a rename through L1 breaks L2's.
    br.clear();
    CHECK(t.renaming("b/k", "L1", 0, br) == fs_err::breaking);
    REQUIRE(br.size() == 1);
    CHECK(br[0].key == "L2");
}

TEST_CASE("an open under an application instance closes another client's open of it, on any shard, flushed first")
{
    handle_table t;
    const auto ask_of = [](std::string app, std::string client, uint32_t uses, uint32_t shares)
    {
        open_ask a;
        a.uses = uses;
        a.shares = shares;
        a.app = std::move(app);
        a.client = std::move(client);
        a.may_wait = false;
        return a;
    };
    const std::string X(16, 'x'), A(16, 'a'), B(16, 'b');
    // Client A's open (shard 0, id 1) writes and shares nothing.
    open_got got;
    std::vector<lease_break> breaks;
    REQUIRE(t.admit("b/k", 1, ask_of(X, A, use_read | use_write, 0), 0, got, breaks) == fs_err::ok);
    // Another instance, or none, meets the share mode.
    CHECK(t.admit("b/k", (uint64_t{1} << 48) | 2, ask_of(std::string(16, 'y'), B, use_read, use_all), 0, got, breaks) ==
          fs_err::sharing);
    CHECK(t.admit("b/k", (uint64_t{1} << 48) | 3, ask_of({}, B, use_read, use_all), 0, got, breaks) == fs_err::sharing);
    // The same client's own second open under the instance closes nothing of its own.
    CHECK(t.admit("b/k", 4, ask_of(X, A, use_read, use_all), 0, got, breaks) == fs_err::sharing);
    // Client B on shard 1 under the same instance: A's open is released, told as a forced break, and flushed first.
    breaks.clear();
    const uint64_t bid = (uint64_t{1} << 48) | 5;
    REQUIRE(t.admit("b/k", bid, ask_of(X, B, use_read | use_write, 0), 0, got, breaks) == fs_err::ok);
    REQUIRE(breaks.size() == 1);
    CHECK(breaks[0].forced);
    CHECK(breaks[0].open == 1);
    CHECK(got.flush == std::vector<uint64_t>{1});
    CHECK(t.opens_of("b/k").size() == 1);
    CHECK(t.opens_of("b/k")[0].id == bid);
    // Versions: a not older open stays and the asking one is FORCED_CLOSED; a newer one takes over.
    open_ask v5 = ask_of(std::string(16, 'v'), A, use_read | use_write, 0);
    v5.app_versioned = true;
    v5.app_high = 5;
    REQUIRE(t.admit("b/v", 10, v5, 0, got, breaks) == fs_err::ok);
    open_ask v4 = ask_of(std::string(16, 'v'), B, use_read, use_all);
    v4.app_versioned = true;
    v4.app_high = 4;
    v4.app_low = 99;
    CHECK(t.admit("b/v", 11, v4, 0, got, breaks) == fs_err::forced_closed);
    v4.app_high = 5;
    v4.app_low = 0;
    CHECK(t.admit("b/v", 12, v4, 0, got, breaks) == fs_err::forced_closed);
    v4.app_low = 1;
    breaks.clear();
    CHECK(t.admit("b/v", 13, v4, 0, got, breaks) == fs_err::ok);
    CHECK(breaks.size() == 1);
    CHECK(got.flush.empty());   // the old open was on this shard: one staging, nothing to flush
}

TEST_CASE("leases: an open beyond a stat open's access breaks writes, one to delete at its close breaks handles too")
{
    open_got got;
    std::vector<lease_break> br;
    // smbtorture smb2.lease.statopen4: an open that reads, writes and deletes nothing but asks FILE_READ_EA (not a
    // stat open) breaks another client's RWH to RH and waits, as any open; a stat open breaks nothing.
    handle_table t;
    t.grant_handles(true);
    REQUIRE(t.admit("b/s", 1, asking(use_read | use_write, use_all, "L1", R | H | W), 0, got, br) == fs_err::ok);
    REQUIRE(t.admit("b/s", 2, asking(0, use_all), 0, got, br) == fs_err::ok);
    CHECK(br.empty());
    open_ask ea = asking(0, use_all);
    ea.not_stat = true;
    CHECK(t.admit("b/s", 3, ea, 0, got, br) == fs_err::breaking);
    REQUIRE(br.size() == 1);
    CHECK(br[0].from == (R | H | W));
    CHECK(br[0].to == (R | H));
    CHECK(br[0].ack);
    // smb2.lease.unlink: another client's open to delete the file at its close breaks the handles of an RH lease
    // (RH -> R, acknowledged), and waits for that.
    handle_table u;
    u.grant_handles(true);
    REQUIRE(u.admit("b/u", 1, asking(use_read, use_all, "L1", R | H), 0, got, br) == fs_err::ok);
    br.clear();
    REQUIRE(u.admit("b/u", 2, asking(use_delete, use_all), 0, got, br) == fs_err::ok);
    CHECK(br.empty());
    u.release(2);
    open_ask del = asking(use_delete, use_all);
    del.delete_on_close = true;
    CHECK(u.admit("b/u", 3, del, 0, got, br) == fs_err::breaking);
    REQUIRE(br.size() == 1);
    CHECK(br[0].from == (R | H));
    CHECK(br[0].to == R);
    CHECK(br[0].ack);
    std::string key;
    std::vector<lease_break> acked;   // what an acknowledgment breaks on (none here)
    REQUIRE(u.ack(1, "L1", R, key, 0, acked) == fs_err::ok);
    CHECK(u.admit("b/u", 3, del, 0, got, br) == fs_err::ok);
}

TEST_CASE("leases and oplocks on one file: an oplock beside a lease that caches handles is none, a lease beside an "
          "oplock caches no handles")
{
    open_got got;
    std::vector<lease_break> br;
    const auto oplock = [](uint64_t, uint32_t want)
    {
        open_ask a = asking(use_read, use_all, "O", want);
        a.lease.level_only = true;
        return a;
    };
    // smbtorture smb2.lease.oplock, first table: RH held, a level II oplock asked -- none.
    handle_table t;
    t.grant_handles(true);
    REQUIRE(t.admit("b/o", 1, asking(use_read, use_all, "L1", R | H), 0, got, br) == fs_err::ok);
    REQUIRE(t.admit("b/o", 2, oplock(2, R), 0, got, br) == fs_err::ok);
    CHECK(got.lease_state == 0);
    CHECK(br.empty());
    // R held: the oplock is level II.
    handle_table u;
    u.grant_handles(true);
    REQUIRE(u.admit("b/o", 1, asking(use_read, use_all, "L1", R), 0, got, br) == fs_err::ok);
    REQUIRE(u.admit("b/o", 2, oplock(2, R), 0, got, br) == fs_err::ok);
    CHECK(got.lease_state == R);
    // Second table: a level II oplock held, a lease of RHW asked -- R.
    handle_table v;
    v.grant_handles(true);
    REQUIRE(v.admit("b/o", 1, oplock(1, R), 0, got, br) == fs_err::ok);
    REQUIRE(got.lease_state == R);
    REQUIRE(v.admit("b/o", 2, asking(use_read, use_all, "L2", R | H | W), 0, got, br) == fs_err::ok);
    CHECK(got.lease_state == R);
    // smb2.lease.statopen: a lease held through a stat open alone still keeps another client's lease from writes.
    handle_table w;
    w.grant_handles(true);
    REQUIRE(w.admit("b/st", 1, asking(0, use_all, "L1", R | H | W), 0, got, br) == fs_err::ok);
    REQUIRE(got.lease_state == (R | H | W));
    br.clear();
    CHECK(w.admit("b/st", 2, asking(use_read | use_write, use_all, "L2", R | H | W), 0, got, br) == fs_err::breaking);
    REQUIRE(br.size() == 1);
    CHECK(br[0].to == (R | H));
    std::string key;
    std::vector<lease_break> acked;   // what an acknowledgment breaks on (none here)
    REQUIRE(w.ack(1, "L1", R | H, key, 0, acked) == fs_err::ok);
    REQUIRE(w.admit("b/st", 2, asking(use_read | use_write, use_all, "L2", R | H | W), 0, got, br) == fs_err::ok);
    CHECK(got.lease_state == (R | H));
}

TEST_CASE("leases: an overwrite of an RH lease is answered while the break to none goes on; of RWH it waits")
{
    // smbtorture smb2.lease.breaking4: nothing the overwrite needs gone is in the lease, so it does not wait.
    open_got got;
    std::vector<lease_break> br;
    handle_table t;
    t.grant_handles(true);
    REQUIRE(t.admit("b/w", 1, asking(use_read, use_all, "L1", R | H), 0, got, br) == fs_err::ok);
    open_ask over = asking(use_write, use_all);
    over.overwrite = true;
    CHECK(t.admit("b/w", 2, over, 0, got, br) == fs_err::ok);
    REQUIRE(br.size() == 1);
    CHECK(br[0].from == (R | H));
    CHECK(br[0].to == 0);
    CHECK(br[0].ack);
    // Another overwrite while that break goes on is not held by it either, and breaks nothing more.
    br.clear();
    CHECK(t.admit("b/w", 3, over, 0, got, br) == fs_err::ok);
    CHECK(br.empty());
    // RWH: the writes are in its way.
    handle_table u;
    u.grant_handles(true);
    REQUIRE(u.admit("b/w", 1, asking(use_read | use_write, use_all, "L1", R | H | W), 0, got, br) == fs_err::ok);
    br.clear();
    CHECK(u.admit("b/w", 2, over, 0, got, br) == fs_err::breaking);
}

TEST_CASE("leases: a break under way is acknowledged as it was told; an open that needs it lower waits and breaks it on")
{
    open_got got;
    std::vector<lease_break> br;
    handle_table t;
    t.grant_handles(true);
    // L1 shares reads and writes, not deletes.
    REQUIRE(t.admit("b/n", 1, asking(use_read, use_read | use_write, "L1", R | H), 0, got, br) == fs_err::ok);
    // An open to delete conflicts: L1's handles are broken (RH -> R), and it waits.
    CHECK(t.admit("b/n", 2, asking(use_delete, use_all), 0, got, br) == fs_err::breaking);
    REQUIRE(br.size() == 1);
    CHECK(br[0].to == R);
    br.clear();
    // An overwrite meanwhile needs the reads gone too: it waits rather than leave L1 caching what it replaces.
    open_ask over = asking(use_write, use_all);
    over.overwrite = true;
    CHECK(t.admit("b/n", 3, over, 0, got, br) == fs_err::breaking);
    CHECK(br.empty());
    // The acknowledgment of R, as told, is taken; the overwrite asked again breaks R to none.
    std::string key;
    std::vector<lease_break> acked;   // what an acknowledgment breaks on (none here)
    REQUIRE(t.ack(1, "L1", R, key, 0, acked) == fs_err::ok);
    CHECK(t.admit("b/n", 3, over, 0, got, br) == fs_err::ok);
    REQUIRE(br.size() == 1);
    CHECK(br[0].from == R);
    CHECK(br[0].to == 0);
}

TEST_CASE("READ_CONTROL alone is a stat open to a lease, not to an oplock")
{
    // smbtorture smb2.oplock.statopen1 against smb2.lease.statopen4.
    open_got got;
    std::vector<lease_break> br;
    open_ask rc = asking(0, use_all);
    rc.not_stat = false;
    rc.not_stat_oplock = true;
    handle_table t;
    t.grant_handles(true);
    open_ask batch = asking(use_read | use_write, use_all, "O", R | H | W);
    batch.lease.level_only = true;
    REQUIRE(t.admit("b/c", 1, batch, 0, got, br) == fs_err::ok);
    REQUIRE(got.lease_state == (R | H | W));
    br.clear();
    CHECK(t.admit("b/c", 2, rc, 0, got, br) == fs_err::breaking);
    REQUIRE(br.size() == 1);
    CHECK(br[0].to == R);
    handle_table u;
    u.grant_handles(true);
    REQUIRE(u.admit("b/c", 1, asking(use_read | use_write, use_all, "L1", R | H | W), 0, got, br) == fs_err::ok);
    br.clear();
    CHECK(u.admit("b/c", 2, rc, 0, got, br) == fs_err::ok);
    CHECK(br.empty());
}

TEST_CASE("a file's rename is refused while another open of its folder may delete it or does not share writing")
{
    // smbtorture smb2.rename.share_delete_and_delete_access, no_share_delete_but_delete_access,
    // no_share_delete_no_delete_access (sharing nothing); share_delete_no_delete_access renames, and so does
    // notify.mask-change beside its watch, which shares reading and writing but not deleting.
    open_got got;
    std::vector<lease_break> br;
    const std::string folder = std::string("b") + '\0' + "d/", file = std::string("b") + '\0' + "d/f.txt";
    const auto rename_with = [&](uint32_t uses, uint32_t shares)
    {
        handle_table t;
        REQUIRE(t.admit(folder, 1, asking(uses, shares), 0, got, br) == fs_err::ok);
        REQUIRE(t.admit(file, 2, asking(use_read | use_write | use_delete, 0), 0, got, br) == fs_err::ok);
        return t.renaming(file, {}, 0, br);
    };
    CHECK(rename_with(use_read | use_delete, use_all) == fs_err::sharing);
    CHECK(rename_with(use_read | use_delete, use_read | use_write) == fs_err::sharing);
    CHECK(rename_with(use_read, 0) == fs_err::sharing);
    CHECK(rename_with(use_read, use_read | use_delete) == fs_err::sharing);
    CHECK(rename_with(use_read, use_all) == fs_err::ok);
    CHECK(rename_with(use_read | use_write, use_read | use_write) == fs_err::ok);
    // An open of attributes alone is in no one's way.
    CHECK(rename_with(0, 0) == fs_err::ok);
    // A file at the top of its bucket: the root's opens.
    handle_table r;
    const std::string root = std::string("b") + '\0', top = std::string("b") + '\0' + "top.txt";
    REQUIRE(r.admit(root, 1, asking(use_read | use_delete, use_all), 0, got, br) == fs_err::ok);
    REQUIRE(r.admit(top, 2, asking(use_read | use_delete, use_all), 0, got, br) == fs_err::ok);
    CHECK(r.renaming(top, {}, 0, br) == fs_err::sharing);
}

TEST_CASE("oplocks: a write keeps its writer's batch oplock and ends its level II; an attributes-only overwrite leaves level II")
{
    open_got got;
    std::vector<lease_break> br;
    // smbtorture smb2.oplock.batch21: the batch holder's own write breaks nothing.
    handle_table t;
    open_ask batch = asking(use_read | use_write, 0, "O1", R | H | W);
    batch.lease.level_only = true;
    REQUIRE(t.admit("b/o", 1, batch, 0, got, br) == fs_err::ok);
    REQUIRE(got.lease_state == (R | H | W));
    CHECK(t.written("b/o", "O1", 0).empty());
    // smb2.oplock.batch1: a level II holder's own write ends its level II.
    handle_table u;
    open_ask two = asking(use_read | use_write, use_all, "O1", R);
    two.lease.level_only = true;
    REQUIRE(u.admit("b/o", 1, two, 0, got, br) == fs_err::ok);
    REQUIRE(got.lease_state == R);
    REQUIRE(u.written("b/o", "O1", 0).size() == 1);
    // smb2.oplock.batch13: an overwrite by an open of attributes alone breaks a batch oplock to level II, no further.
    handle_table v;
    open_ask held = asking(use_read | use_write, use_all, "O1", R | H | W);
    held.lease.level_only = true;
    REQUIRE(v.admit("b/o", 1, held, 0, got, br) == fs_err::ok);
    br.clear();
    open_ask over = asking(use_write, use_all);
    over.overwrite = true;
    over.not_stat_oplock = false;
    CHECK(v.admit("b/o", 2, over, 0, got, br) == fs_err::breaking);
    REQUIRE(br.size() == 1);
    CHECK(br[0].to == R);
    std::string key;
    std::vector<lease_break> acked;   // what an acknowledgment breaks on (none here)
    REQUIRE(v.ack(1, "O1", R, key, 0, acked) == fs_err::ok);
    br.clear();
    CHECK(v.admit("b/o", 2, over, 0, got, br) == fs_err::ok);
    CHECK(br.empty());
}

TEST_CASE("an open of attributes alone that made the file is granted its batch oplock, keeps no share modes, and is broken as any")
{
    // smbtorture smb2.oplock.batch9: made with attributes only, sharing nothing, a batch oplock granted; a normal open
    // after it is let in and breaks the oplock to level II.
    open_got got;
    std::vector<lease_break> br;
    handle_table t;
    // As the SMB server asks it: no uses (attributes alone, the file made by it), sharing nothing.
    open_ask made = asking(0, 0, "O1", R | H | W);
    made.lease.level_only = true;
    made.overwrite = true;
    REQUIRE(t.admit("b/a", 1, made, 0, got, br) == fs_err::ok);
    CHECK(got.lease_state == (R | H | W));
    br.clear();
    open_ask normal = asking(use_read | use_write | use_delete, use_all, "O2", R | H | W);
    normal.lease.level_only = true;
    CHECK(t.admit("b/a", 2, normal, 0, got, br) == fs_err::breaking);
    REQUIRE(br.size() == 1);
    CHECK(br[0].to == R);
    std::string key;
    std::vector<lease_break> acked;   // what an acknowledgment breaks on (none here)
    REQUIRE(t.ack(1, "O1", R, key, 0, acked) == fs_err::ok);
    REQUIRE(t.admit("b/a", 2, normal, 0, got, br) == fs_err::ok);
    // Level II on the wire: reads, no writes (connection::oplock_of_cached).
    CHECK((got.lease_state & R) != 0);
    CHECK((got.lease_state & W) == 0);
}

TEST_CASE("a file set delete-pending breaks the handles other clients' leases cache, its setter's own kept")
{
    // smbtorture smb2.lease.unlink (4.23): the second client sets delete on close by SET_INFO.
    open_got got;
    std::vector<lease_break> br;
    handle_table t;
    t.grant_handles(true);
    REQUIRE(t.admit("b/d", 1, asking(use_read, use_all, "L1", R | H), 0, got, br) == fs_err::ok);
    REQUIRE(t.admit("b/d", 2, asking(use_read | use_delete, use_all, "L2", R | H), 0, got, br) == fs_err::ok);
    REQUIRE(got.lease_state == (R | H));
    br.clear();
    std::string key;
    REQUIRE(t.set_delete_pending(2, true, 0, br, key) == fs_err::ok);
    CHECK(key == "b/d");
    REQUIRE(br.size() == 1);
    CHECK(br[0].key == "L1");
    CHECK(br[0].from == (R | H));
    CHECK(br[0].to == R);
    CHECK(br[0].ack);
    // Set off again: nothing more.
    br.clear();
    REQUIRE(t.set_delete_pending(2, false, 0, br, key) == fs_err::ok);
    CHECK(br.empty());
}

TEST_CASE("a rename that would replace a file open elsewhere waits for its leases' handles, and is refused while it stays open")
{
    // smbtorture smb2.lease.v2_rename_target_overwrite.
    open_got got;
    std::vector<lease_break> br;
    handle_table t;
    t.grant_handles(true);
    REQUIRE(t.admit("b/src", 1, asking(use_read | use_write | use_delete, use_all, "L1", R | H | W), 0, got, br) == fs_err::ok);
    REQUIRE(t.admit("b/dst", 2, asking(use_read | use_write, use_all, "L2", R | H | W), 0, got, br) == fs_err::ok);
    br.clear();
    CHECK(t.renaming("b/src", "L1", 0, br, "b/dst") == fs_err::breaking);
    REQUIRE(br.size() == 1);
    CHECK(br[0].key == "L2");
    CHECK(br[0].from == (R | H | W));
    CHECK(br[0].to == (R | W));
    // Acknowledged, the file still open: refused, and asked again with no handles cached, at once.
    std::string key;
    std::vector<lease_break> acked;   // what an acknowledgment breaks on (none here)
    REQUIRE(t.ack(2, "L2", R | W, key, 0, acked) == fs_err::ok);
    br.clear();
    CHECK(t.renaming("b/src", "L1", 0, br, "b/dst") == fs_err::access);
    CHECK(br.empty());
    // Not open: the rename goes on.
    t.release(2);
    br.clear();
    CHECK(t.renaming("b/src", "L1", 0, br, "b/dst") == fs_err::ok);
    // Onto itself (a change of case): not refused.
    CHECK(t.renaming("b/src", "L1", 0, br, "b/src") == fs_err::ok);
}

TEST_CASE("no lease is granted caching of a file another open holds byte-range locks of")
{
    // smbtorture smb2.lease.lease-epoch.
    open_got got;
    std::vector<lease_break> br;
    handle_table t;
    t.grant_handles(true);
    REQUIRE(t.admit("b/l", 1, asking(use_read | use_write, use_all), 0, got, br) == fs_err::ok);
    std::string key;
    REQUIRE(t.lock(1, {{0, 1, true}}, key) == fs_err::ok);
    open_ask leased = asking(use_read, use_all, "L1", R);
    leased.lease.epoch = 100;
    REQUIRE(t.admit("b/l", 2, leased, 0, got, br) == fs_err::ok);
    CHECK(got.lease_state == 0);
    // Granted nothing, the lease keeps the client's epoch.
    CHECK(got.epoch == 100);
}

TEST_CASE("a folder's rename breaks the handles leases cache under it, is refused while a file stays open, begins once none is")
{
    // smbtorture smb2.lease.rename_dir_openfile.
    open_got got;
    std::vector<lease_break> br;
    std::vector<std::string> keys;
    handle_table t;
    t.grant_handles(true);
    REQUIRE(t.admit("b/d/f", 1, asking(use_read, use_all, "L1", R | H), 0, got, br) == fs_err::ok);
    br.clear();
    CHECK(t.begin_tree_move("b/d/", "b/e/", 0, br, keys) == fs_err::breaking);
    REQUIRE(br.size() == 1);
    CHECK(br[0].from == (R | H));
    CHECK(br[0].to == R);
    CHECK(keys == std::vector<std::string>{"b/d/f"});
    // Asked again while the break goes on: still waiting.
    br.clear();
    keys.clear();
    CHECK(t.begin_tree_move("b/d/", "b/e/", 0, br, keys) == fs_err::breaking);
    CHECK(br.empty());
    // Acknowledged, the file still open: refused.
    std::string key;
    std::vector<lease_break> acked;   // what an acknowledgment breaks on (none here)
    REQUIRE(t.ack(1, "L1", R, key, 0, acked) == fs_err::ok);
    CHECK(t.begin_tree_move("b/d/", "b/e/", 0, br, keys) == fs_err::access);
    // Its client closed it on the break: the rename begins.
    t.release(1);
    CHECK(t.begin_tree_move("b/d/", "b/e/", 0, br, keys) == fs_err::ok);
    t.end_tree_move("b/d/", "b/e/");
    // A file open with no lease that caches handles: refused at once.
    handle_table u;
    REQUIRE(u.admit("b/d/g", 1, asking(use_read, use_all), 0, got, br) == fs_err::ok);
    br.clear();
    CHECK(u.begin_tree_move("b/d/", "b/e/", 0, br, keys) == fs_err::access);
    CHECK(br.empty());
}

TEST_CASE("leases: opens waiting on one lease are broken for in steps, handles and writes first, and wait together")
{
    // smbtorture smb2.lease.breaking3: RWH held; a reader waits for RWH -> RH; an overwrite meanwhile waits and breaks
    // nothing yet; acknowledged, the next break is RH -> R, both still waiting; acknowledged again, the reader goes
    // on and the overwrite breaks R to none, which asks for no acknowledgment, and goes on.
    open_got got;
    std::vector<lease_break> br;
    handle_table t;
    t.grant_handles(true);
    REQUIRE(t.admit("b/s", 1, asking(use_read | use_write, use_all, "L1", R | H | W), 0, got, br) == fs_err::ok);
    open_ask reader = asking(use_read | use_write, use_all);
    open_ask over = asking(use_write, use_all);
    over.overwrite = true;
    br.clear();
    CHECK(t.admit("b/s", 2, reader, 0, got, br) == fs_err::breaking);
    REQUIRE(br.size() == 1);
    CHECK(br[0].to == (R | H));
    const uint16_t first = br[0].epoch;
    br.clear();
    CHECK(t.admit("b/s", 3, over, 0, got, br) == fs_err::breaking);
    CHECK(br.empty());
    std::string key;
    std::vector<lease_break> acked;   // what an acknowledgment breaks on (none here)
    REQUIRE(t.ack(1, "L1", R | H, key, 0, acked) == fs_err::ok);
    reader.waited = over.waited = true;
    br.clear();
    CHECK(t.admit("b/s", 2, reader, 0, got, br) == fs_err::breaking);
    REQUIRE(br.size() == 1);
    CHECK(br[0].from == (R | H));
    CHECK(br[0].to == R);
    CHECK(br[0].ack);
    // It goes on from the first: the same epoch (smb2.lease.v2_breaking3).
    CHECK(br[0].epoch == first);
    br.clear();
    CHECK(t.admit("b/s", 3, over, 0, got, br) == fs_err::breaking);
    CHECK(br.empty());
    REQUIRE(t.ack(1, "L1", R, key, 0, acked) == fs_err::ok);
    br.clear();
    CHECK(t.admit("b/s", 2, reader, 0, got, br) == fs_err::ok);
    CHECK(br.empty());
    CHECK(t.admit("b/s", 3, over, 0, got, br) == fs_err::ok);
    REQUIRE(br.size() == 1);
    CHECK(br[0].from == R);
    CHECK(br[0].to == 0);
    CHECK_FALSE(br[0].ack);
    // Asked by an open that waited: still the same break, the same epoch.
    CHECK(br[0].epoch == first);
}

TEST_CASE("oplocks: a level II held as RH (granted beside another open) is ended by its own writer's write too")
{
    // smbtorture smb2.oplock.batch9: the writer's own level II, kept in the table as R|H, broken to none.
    open_got got;
    std::vector<lease_break> br;
    handle_table t;
    open_ask two = asking(use_read, use_all, "O1", R | H);
    two.lease.level_only = true;
    REQUIRE(t.admit("b/o", 1, two, 0, got, br) == fs_err::ok);
    REQUIRE((got.lease_state & W) == 0);
    REQUIRE(got.lease_state != 0);
    br = t.written("b/o", "O1", 0);
    REQUIRE(br.size() == 1);
    CHECK(br[0].to == 0);
}

TEST_CASE("leases: a WRITE while a lease is being broken -- its acknowledgment of the state told is taken, and the lease "
          "is broken on to none then (an NFS write beside a SMB client's lease)")
{
    handle_table t;
    t.grant_handles(true);
    open_got got;
    std::vector<lease_break> br;
    // A SMB client alone with the file: R, H and W.
    REQUIRE(t.admit("b/k", 1, asking(use_read, use_all, "L1", R | H | W), 0, got, br) == fs_err::ok);
    REQUIRE(got.lease_state == (R | H | W));
    // Another client's open to write, which may not wait (NFS's): L1 is told to RH, and the open goes on.
    open_ask nfs = asking(use_read | use_write, use_all);
    nfs.may_wait = false;
    REQUIRE(t.admit("b/k", 2, nfs, 0, got, br) == fs_err::ok);
    REQUIRE(br.size() == 1);
    CHECK(br[0].to == (R | H));
    const uint16_t first = br[0].epoch;
    // Its WRITE before L1 acknowledged: nothing told twice at once.
    CHECK(t.written("b/k", "", 0).empty());
    // The acknowledgment of RH is the one taken, and L1 is broken on to none: its reads are stale.
    std::string key;
    std::vector<lease_break> acked;
    REQUIRE(t.ack(1, "L1", R | H, key, 0, acked) == fs_err::ok);
    REQUIRE(acked.size() == 1);
    CHECK(acked[0].from == (R | H));
    CHECK(acked[0].to == 0u);
    // A break of its own, a new epoch: Linux's cifs takes one of the epoch it acknowledged for that one again.
    CHECK(acked[0].epoch == first + 1);
    acked.clear();
    REQUIRE(t.ack(1, "L1", 0, key, 0, acked) == fs_err::ok);
    CHECK(acked.empty());
}

TEST_CASE("a delete-pending file goes at the last close of it and its named streams, whichever closes last (smbtorture "
          "smb2.streams.delete)")
{
    handle_table t;
    open_got got;
    std::vector<lease_break> br;
    open_ask stream = asking(use_read | use_write, use_all);
    stream.stream = "s1";
    REQUIRE(t.admit("b/f", 1, asking(use_read | use_delete, use_all), 0, got, br) == fs_err::ok);
    REQUIRE(t.admit(table_key("b/f", stream), 2, stream, 0, got, br) == fs_err::ok);
    REQUIRE(t.set_delete_pending(1, true) == fs_err::ok);
    // A stream of it takes no new open now.
    CHECK(t.admit(table_key("b/f", stream), 3, stream, 0, got, br) == fs_err::delete_pending);
    // The file's own close is not its last: its stream is open.
    bool remove_now = true;
    t.release(1, remove_now);
    CHECK_FALSE(remove_now);
    CHECK(t.admit("b/f", 4, asking(use_read, use_all), 0, got, br) == fs_err::delete_pending);
    // The stream's close is: the file is removed by that closer, and the stream, never set to be removed, is not.
    bool remove_stream = true;
    t.release(2, remove_now, &remove_stream);
    CHECK(remove_now);
    CHECK_FALSE(remove_stream);
    CHECK(t.admit("b/f", 5, asking(use_read, use_all), 0, got, br) == fs_err::ok);
}

TEST_CASE("a named stream set to be removed is pending until its last close, which removes it, and taken again after it; "
          "its file is not removed for it (smbtorture smb2.streams.io)")
{
    handle_table t;
    open_got got;
    std::vector<lease_break> br;
    open_ask stream = asking(use_read | use_write | use_delete, use_delete);
    stream.stream = "s2";
    const std::string sk = table_key("b/f", stream);
    REQUIRE(t.admit(sk, 1, stream, 0, got, br) == fs_err::ok);
    REQUIRE(t.set_delete_pending(1, true) == fs_err::ok);
    CHECK(t.admit(sk, 2, stream, 0, got, br) == fs_err::delete_pending);
    bool remove_now = true, remove_stream = false;
    t.release(1, remove_now, &remove_stream);
    CHECK_FALSE(remove_now);
    // Its closer removes it (before, nothing did: the stream outlived its delete-on-close).
    CHECK(remove_stream);
    // The stream gone, a stream of that name is made anew; the file takes opens as before.
    CHECK(t.admit(sk, 3, stream, 0, got, br) == fs_err::ok);
    CHECK(t.admit("b/f", 4, asking(use_read, use_all), 0, got, br) == fs_err::ok);
}

TEST_CASE("two opens that both found a name free: the first entered has it, a second CREATE is refused and an OPEN_IF "
          "finds it made (smbtorture smb2.create.multi, smb2.create.mkdir-dup)")
{
    handle_table t;
    open_got got;
    std::vector<lease_break> br;
    open_ask first = asking(use_read | use_write, use_all);
    first.new_name = true;
    first.only_new = true;
    REQUIRE(t.admit("b/new.txt", 1, first, 0, got, br) == fs_err::ok);
    CHECK_FALSE(got.existed);
    // Before, the second was admitted beside it, and both answered CREATED.
    open_got second;
    CHECK(t.admit("b/new.txt", 2, first, 0, second, br) == fs_err::exists);
    open_ask open_if = first;
    open_if.only_new = false;
    open_got third;
    REQUIRE(t.admit("b/new.txt", 3, open_if, 0, third, br) == fs_err::ok);
    CHECK(third.existed);
    // A name nobody holds is new to the next one.
    open_got fourth;
    REQUIRE(t.admit("b/other.txt", 4, open_if, 0, fourth, br) == fs_err::ok);
    CHECK_FALSE(fourth.existed);
}

TEST_CASE("beside byte-range locks a lease of reads alone is granted nothing, one of reads and handles is "
          "(smbtorture smb2.lease.lease-epoch, lock2)")
{
    handle_table t;
    open_got got;
    std::vector<lease_break> br;
    std::string key;
    REQUIRE(t.admit("b/k", 1, asking(use_read | use_write, use_all, "L1", R | W | H), 0, got, br) == fs_err::ok);
    REQUIRE(got.lease_state == (R | W | H));
    REQUIRE(t.lock(1, {{0, 1, true}}, key) == fs_err::ok);
    // Another client asks RWH: the first lease is told to give up its writes, and once it has, the second is granted
    // RH. Before, nothing was granted.
    open_got second;
    REQUIRE(t.admit("b/k", 2, asking(use_read | use_write, use_all, "L2", R | W | H), 0, second, br) == fs_err::breaking);
    REQUIRE(br.size() == 1);
    CHECK(br[0].to == (R | H));
    std::vector<lease_break> acked;
    REQUIRE(t.ack(1, "L1", R | H, key, 0, acked) == fs_err::ok);
    br.clear();
    REQUIRE(t.admit("b/k", 2, asking(use_read | use_write, use_all, "L2", R | W | H), 0, second, br) == fs_err::ok);
    CHECK(second.lease_state == (R | H));
    // Reads alone are cached of no file with byte-range locks.
    open_got third;
    REQUIRE(t.admit("b/k", 3, asking(use_read, use_all, "L3", R), 0, third, br) == fs_err::ok);
    CHECK(third.lease_state == 0);
}

TEST_CASE("a protocol's name is the one its lease breaks are counted under, any other is `other`")
{
    CHECK(break_proto_of("smb") == break_proto::smb);
    CHECK(break_proto_of("nfs") == break_proto::nfs);
    CHECK(break_proto_of("sftp") == break_proto::sftp);
    CHECK(break_proto_of("ftp") == break_proto::ftp);
    CHECK(break_proto_of("webdav") == break_proto::webdav);
    CHECK(break_proto_of("rpc") == break_proto::other);
    CHECK(break_proto_of("") == break_proto::other);
    // The names the counter's labels carry, by value.
    CHECK(break_cause_names[static_cast<uint8_t>(break_cause::remove)] == "delete");
    CHECK(break_proto_names[static_cast<uint8_t>(break_proto::cluster)] == "cluster");
}

TEST_CASE("a child's change leaves the folder's lease its ParentLeaseKey names unbroken, whichever client holds it "
          "(smbtorture smb2.dirlease.seteof)")
{
    handle_table t;
    t.grant_handles(true);
    open_got got;
    std::vector<lease_break> br;
    // A lease is named by its client's GUID and its key, 16 bytes each.
    const std::string guid1(16, 'a'), guid2(16, 'b'), key(16, 'k'), other(16, 'o');
    REQUIRE(t.admit("b/d/", 1, asking(use_read, use_all, guid1 + key, R | H), 0, got, br) == fs_err::ok);
    CHECK(got.lease_state == (R | H));
    // The first client's own change, and a second client's naming the same key as its parent: nothing broken.
    CHECK(t.child_changed("b/d/", 0, guid1 + key).empty());
    CHECK(t.child_changed("b/d/", 0, guid2 + key).empty());
    CHECK(parent_lease_spares(guid1 + key, guid2 + key));
    // Another parent key, or none, breaks it to none.
    CHECK_FALSE(parent_lease_spares(guid1 + key, guid2 + other));
    const auto broke = t.child_changed("b/d/", 0, guid2 + other);
    REQUIRE(broke.size() == 1);
    CHECK(broke[0].to == 0);
}

TEST_CASE("a snapshot of a key's leases is written over a kept vector and compared where the leases lie")
{
    handle_table t;
    t.grant_handles(true);
    open_got got;
    std::vector<lease_break> br;
    std::vector<lease_entry> snap(3, lease_entry{std::string(40, 'x'), 7, true});
    // No lease: none written, the kept entries left for their room, and an empty table the same as none.
    CHECK(t.leases_into("b/k", snap) == 0);
    CHECK(snap.size() == 3);
    CHECK(t.leases_are("b/k", snap, 0));
    REQUIRE(t.admit("b/k", 1, asking(use_read, use_all, "L1-a-lease-key-past-the-short-string", R | H), 0, got, br) == fs_err::ok);
    CHECK_FALSE(t.leases_are("b/k", snap, 0));
    REQUIRE(t.leases_into("b/k", snap) == 1);
    CHECK(snap[0] == lease_entry{"L1-a-lease-key-past-the-short-string", R | H, false});
    CHECK(snap.size() == 3);
    CHECK(t.leases_are("b/k", snap, 1));
    // A state broken, a lease added or one given up is told apart from the snapshot.
    REQUIRE(t.admit("b/k", 2, asking(use_read, use_all, "L2", R), 0, got, br) == fs_err::ok);
    CHECK_FALSE(t.leases_are("b/k", snap, 1));
    REQUIRE(t.leases_into("b/k", snap) == 2);
    CHECK(t.leases_are("b/k", snap, 2));
    // A break changes nothing until it is acknowledged, and then the state differs.
    br = t.written("b/k", "L2", 0);
    REQUIRE(br.size() == 1);
    CHECK(t.leases_are("b/k", snap, 2));
    std::string key;
    std::vector<lease_break> acked;
    REQUIRE(t.ack(1, "L1-a-lease-key-past-the-short-string", br[0].to, key, 0, acked) == fs_err::ok);
    CHECK_FALSE(t.leases_are("b/k", snap, 2));
    CHECK(t.leases_of("b/k").size() == 2);
    // The copy leases_of answers is the snapshot's first entries.
    REQUIRE(t.leases_into("b/k", snap) == 2);
    CHECK(t.leases_of("b/k") == std::vector<lease_entry>(snap.begin(), snap.begin() + 2));
}
