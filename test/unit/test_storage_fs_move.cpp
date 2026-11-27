#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"
// fs_move (share_P76 8.2.3) and fs_index (8.2.1) on a real store: a file renamed is the same file under its new name
// (its id and generation), another made under the old name is another file, one deleted and put again over S3 is of
// another generation, and a folder renamed is listed whole -- under the old name or the new one -- while its keys move.
#include <algorithm>
#include <string>
#include <vector>

#include "storage_drive_rig.h"

using namespace socketley;
using namespace socketley::storage;
using socketley::storage::test::drive_rig;

namespace
{

// A file the drive makes: staged, written and committed.
void make(drive_rig& r, const std::string& key, const std::string& data)
{
    auto st = r.stage(key, false);
    REQUIRE(r.write(*st, 0, data) == fs::fs_err::ok);
    REQUIRE(r.commit(*st) == fs::fs_err::ok);
}

// The store's clock past the millisecond it is in: two puts of a key are of two moments.
void next_ms(drive_rig& r)
{
    const uint64_t at = r.run->store().now_ms();
    r.until([&] { return r.run->store().now_ms() > at; }, 1000);
}

size_t count(const std::vector<std::string>& v, const std::string& x)
{
    return static_cast<size_t>(std::count(v.begin(), v.end(), x));
}

}   // namespace

TEST_CASE("a file renamed keeps its id and generation, and one made under its old name is another file")
{
    drive_rig r;
    make(r, "a.txt", "the first a");
    const fs::node a = r.stat("a.txt");
    REQUIRE(a.err == fs::fs_err::ok);
    CHECK(a.generation != fs::any_generation);
    // A file the drive makes has an id of its own, not its name's: the name is had again by another file.
    CHECK(a.file_id != default_file_id(r.s.bucket, "a.txt"));

    REQUIRE(r.move("a.txt", "b.txt") == fs::fs_err::ok);
    const fs::node moved = r.stat("b.txt");
    CHECK(moved.file_id == a.file_id);
    CHECK(moved.generation == a.generation);

    make(r, "a.txt", "another a");
    const fs::node again = r.stat("a.txt");
    CHECK(again.file_id != a.file_id);
    CHECK(r.key_of_id(a.file_id, a.generation) == std::pair{fs::fs_err::ok, std::string("b.txt")});
    CHECK(r.key_of_id(again.file_id, again.generation) == std::pair{fs::fs_err::ok, std::string("a.txt")});
}

TEST_CASE("a file deleted and put again over S3 is of another generation, which a handle of the one before misses")
{
    drive_rig r;
    REQUIRE(r.put("s.txt", "put over S3") == st::ok);
    const fs::node before = r.stat("s.txt");
    REQUIRE(before.err == fs::fs_err::ok);
    // Never written by the drive: the id is the name's.
    CHECK(before.file_id == default_file_id(r.s.bucket, "s.txt"));
    REQUIRE(r.remove("s.txt") == st::ok);
    next_ms(r);
    REQUIRE(r.put("s.txt", "put again") == st::ok);
    const fs::node after = r.stat("s.txt");
    CHECK(after.file_id == before.file_id);
    CHECK(after.generation != before.generation);
    CHECK(r.key_of_id(before.file_id, before.generation).first == fs::fs_err::not_found);
    CHECK(r.key_of_id(after.file_id, after.generation) == std::pair{fs::fs_err::ok, std::string("s.txt")});
    // A handle written before generations were finds the file by its id alone.
    CHECK(r.key_of_id(before.file_id, fs::any_generation) == std::pair{fs::fs_err::ok, std::string("s.txt")});
}

TEST_CASE("the drive's write of a file S3 put is the same file: its id and generation through the commit")
{
    drive_rig r;
    REQUIRE(r.put("e.txt", "put over S3") == st::ok);
    const fs::node before = r.stat("e.txt");
    next_ms(r);
    auto st = r.stage("e.txt", true);
    REQUIRE(r.write(*st, 0, "written") == fs::fs_err::ok);
    REQUIRE(r.commit(*st) == fs::fs_err::ok);
    const fs::node after = r.stat("e.txt");
    CHECK(r.read("e.txt") == "writtenr S3");
    CHECK(after.file_id == before.file_id);
    CHECK(after.generation == before.generation);
    // And an open that empties it (O_TRUNC) as well.
    next_ms(r);
    auto st2 = r.stage("e.txt", false);
    REQUIRE(r.write(*st2, 0, "emptied first") == fs::fs_err::ok);
    REQUIRE(r.commit(*st2) == fs::fs_err::ok);
    CHECK(r.stat("e.txt").generation == before.generation);
    CHECK(r.key_of_id(before.file_id, before.generation) == std::pair{fs::fs_err::ok, std::string("e.txt")});
    // An S3 PUT over it overwrites it, as another client's overwrite does: the same file, its handles reach it.
    next_ms(r);
    REQUIRE(r.put("e.txt", "replaced") == st::ok);
    CHECK(r.stat("e.txt").file_id == before.file_id);
    CHECK(r.stat("e.txt").generation == before.generation);
    CHECK(r.key_of_id(before.file_id, before.generation) == std::pair{fs::fs_err::ok, std::string("e.txt")});
}

TEST_CASE("an S3 PUT over a file the drive made overwrites it: the drive's id and generation stay, and its handle finds it")
{
    drive_rig r;
    make(r, "m.txt", "made by the drive");
    const fs::node made = r.stat("m.txt");
    REQUIRE(made.file_id != default_file_id(r.s.bucket, "m.txt"));
    next_ms(r);
    REQUIRE(r.put("m.txt", "put over S3") == st::ok);
    const fs::node put = r.stat("m.txt");
    CHECK(put.file_id == made.file_id);
    CHECK(put.generation == made.generation);
    CHECK(r.key_of_id(made.file_id, made.generation) == std::pair{fs::fs_err::ok, std::string("m.txt")});
    // Deleted first, it is gone: the put after it is another file, which the old handle misses.
    REQUIRE(r.remove("m.txt") == st::ok);
    next_ms(r);
    REQUIRE(r.put("m.txt", "made again over S3") == st::ok);
    CHECK(r.key_of_id(made.file_id, made.generation).first == fs::fs_err::not_found);
}

TEST_CASE("a folder renamed is listed whole, under its old name or its new one, while its keys move")
{
    drive_rig r;
    constexpr int n = 400;
    for (int i = 0; i < n; ++i)
        REQUIRE(r.put("big/f" + std::to_string(1000 + i), "x") == st::ok);
    REQUIRE(r.put("other/kept.txt", "beside it") == st::ok);

    bool moved = false;
    fs::fs_err got = fs::fs_err::io;
    r.b->move(r.w, r.s, "big/", "moved/", false, [&](fs::fs_err e) { got = e; moved = true; });
    // Listings asked all the while the rename runs, each answered on its own.
    struct seen
    {
        std::vector<std::string> root, folder;
        bool done{false};
    };
    std::vector<std::shared_ptr<seen>> asked;
    int listings = 0;
    while (!moved && listings < 400)
    {
        auto sn = std::make_shared<seen>();
        asked.push_back(sn);
        ++listings;
        r.b->list(r.w, r.s, "", {}, 1000, [sn, &r](fs::fs_err e, std::vector<fs::entry> v, std::string)
        {
            CHECK(e == fs::fs_err::ok);
            for (fs::entry& x : v)
                sn->root.push_back(x.name + (x.n.directory ? "/" : ""));
            const bool old_name = count(sn->root, "big/") == 1;
            r.b->list(r.w, r.s, old_name ? "big/" : "moved/", {}, 1000,
                      [sn](fs::fs_err, std::vector<fs::entry> v2, std::string)
            {
                for (fs::entry& x : v2)
                    sn->folder.push_back(x.name);
                sn->done = true;
            });
        });
        r.loop.poll_completions(1);
    }
    REQUIRE(r.until([&] { return moved && std::all_of(asked.begin(), asked.end(), [](auto& a) { return a->done; }); }));
    CHECK(got == fs::fs_err::ok);
    CHECK(listings > 1);
    int whole = 0;
    for (const auto& a : asked)
    {
        // The share shows one of the two folders, and that folder all of its files.
        CHECK(count(a->root, "big/") + count(a->root, "moved/") == 1);
        CHECK(a->folder.size() == static_cast<size_t>(n));
        whole += a->folder.size() == static_cast<size_t>(n) ? 1 : 0;
    }
    CHECK(whole == static_cast<int>(asked.size()));
    CHECK(r.names("moved/").size() == static_cast<size_t>(n));
    CHECK(r.keys("big/").empty());
    // A folder beside it was never waited for and is as it was.
    CHECK(r.names("other/") == std::vector<std::string>{"kept.txt"});
}

TEST_CASE("a name under a folder being renamed is found once the rename is over, where it is then")
{
    drive_rig r;
    for (int i = 0; i < 200; ++i)
        REQUIRE(r.put("dir/f" + std::to_string(1000 + i), "x") == st::ok);
    bool moved = false;
    r.b->move(r.w, r.s, "dir/", "renamed/", false, [&](fs::fs_err) { moved = true; });
    // Asked while the rename runs: a file at its old name or its new one, never at neither.
    std::vector<std::pair<std::shared_ptr<fs::node>, std::shared_ptr<fs::node>>> asked;
    while (!moved && asked.size() < 200)
    {
        auto o = std::make_shared<fs::node>(), m = std::make_shared<fs::node>();
        o->err = m->err = fs::fs_err::io;
        r.b->stat(r.w, r.s, "dir/f1100", [o](fs::node x) { *o = std::move(x); });
        r.b->stat(r.w, r.s, "renamed/f1100", [m](fs::node x) { *m = std::move(x); });
        asked.emplace_back(o, m);
        r.loop.poll_completions(1);
    }
    REQUIRE(r.until([&] { return moved && std::all_of(asked.begin(), asked.end(), [](auto& a)
                                 { return a.first->err != fs::fs_err::io && a.second->err != fs::fs_err::io; }); }));
    for (const auto& [o, m] : asked)
        CHECK((o->err == fs::fs_err::ok) + (m->err == fs::fs_err::ok) == 1);
}

TEST_CASE("a listing that ran across a rename's being told is made again, and one beside it is not")
{
    drive_rig r;
    storage_run& run = *r.run;
    // Begun before any rename was told.
    const uint64_t before = run.m_tree_told_count;
    CHECK_FALSE(run.tree_crossed(before, "files", "big/", true));
    run.tree_rename_told("files", "a/big/", "a/moved/");
    // What it covers: both folders and what lies in them, the folder they are in, and a name that is one of them.
    CHECK(run.tree_crossed(before, "files", "a/big/", true));
    CHECK(run.tree_crossed(before, "files", "a/moved/sub/", true));
    CHECK(run.tree_crossed(before, "files", "a/", true));
    CHECK(run.tree_crossed(before, "files", "a/big/f1", false));
    CHECK(run.tree_crossed(before, "files", "a/moved", false));
    // And what it does not: a folder beside them, the folder above their parent, another bucket, a file beside them.
    CHECK_FALSE(run.tree_crossed(before, "files", "a/other/", true));
    CHECK_FALSE(run.tree_crossed(before, "files", "", true));
    CHECK_FALSE(run.tree_crossed(before, "else", "a/big/", true));
    CHECK_FALSE(run.tree_crossed(before, "files", "a/file.txt", false));
    // Begun after it was told: it waited instead, and is not made again for it.
    const uint64_t after = run.m_tree_told_count;
    CHECK_FALSE(run.tree_crossed(after, "files", "a/big/", true));
    // While it runs a listing of its folders waits; told again it is the same rename, not another.
    int ran = 0;
    CHECK(run.after_tree_rename("files", "a/big/", true, [&] { ++ran; }));
    CHECK_FALSE(run.after_tree_rename("files", "a/other/", true, [&] { ++ran; }));
    run.tree_rename_told("files", "a/big/", "a/moved/");
    CHECK(run.m_tree_told_count == after);
    CHECK(run.m_tree_renames.size() == 1);
    CHECK(ran == 0);
    run.tree_rename_over("files", "a/big/", "a/moved/");
    CHECK(ran == 1);
    CHECK_FALSE(run.after_tree_rename("files", "a/big/", true, [&] { ++ran; }));
    // Over, it is still what a listing begun before it ran across.
    CHECK(run.tree_crossed(before, "files", "a/big/", true));
}

TEST_CASE("a file S3 put, renamed by a drive, keeps its id through what follows: a write, and a change of its fs fields")
{
    drive_rig r;
    // Renamed, then written: the staging reads the id from the object's header, where the rename wrote it down.
    REQUIRE(r.put("a.exe", "put over S3") == st::ok);
    const fs::node a = r.stat("a.exe");
    REQUIRE(a.file_id == default_file_id(r.s.bucket, "a.exe"));
    REQUIRE(r.move("a.exe", "b.exe") == fs::fs_err::ok);
    CHECK(r.stat("b.exe").file_id == a.file_id);
    {
        auto st = r.stage("b.exe", true);
        REQUIRE(r.write(*st, 0, "PUT") == fs::fs_err::ok);
        REQUIRE(r.commit(*st) == fs::fs_err::ok);
    }
    CHECK(r.read("b.exe") == "PUT over S3");
    CHECK(r.stat("b.exe").file_id == a.file_id);
    CHECK(r.stat("b.exe").generation == a.generation);
    CHECK(r.key_of_id(a.file_id, a.generation) == std::pair{fs::fs_err::ok, std::string("b.exe")});

    // Renamed, its mode set (the header's fs fields written again), then written.
    REQUIRE(r.put("c.exe", "another") == st::ok);
    const fs::node c = r.stat("c.exe");
    REQUIRE(r.move("c.exe", "d.exe") == fs::fs_err::ok);
    fs::fs_err set = fs::fs_err::io;
    bool fired = false;
    r.b->set_posix(r.w, r.s, "d.exe", true, 0640, false, 0, 0, [&](fs::fs_err e) { set = e; fired = true; });
    REQUIRE(r.until([&] { return fired; }));
    REQUIRE(set == fs::fs_err::ok);
    CHECK(r.stat("d.exe").file_id == c.file_id);
    {
        auto st = r.stage("d.exe", true);
        REQUIRE(r.write(*st, 0, "ANOTHER") == fs::fs_err::ok);
        REQUIRE(r.commit(*st) == fs::fs_err::ok);
    }
    CHECK(r.stat("d.exe").file_id == c.file_id);
    CHECK(r.stat("d.exe").generation == c.generation);
    CHECK(r.key_of_id(c.file_id, c.generation) == std::pair{fs::fs_err::ok, std::string("d.exe")});
}

namespace
{
// The id an open of `key` reads from the object's header (its meta's, which the slot's id is put into), 0 for none.
uint64_t header_id(drive_rig& r, const std::string& key)
{
    open_result o;
    bool fired = false;
    r.run->store().open_object(r.s.bucket, key, 0, [&](open_result got) { o = std::move(got); fired = true; });
    REQUIRE(r.until([&] { return fired; }));
    REQUIRE(o.status == st::ok);
    if (o.fd >= 0)
        ::close(o.fd);
    uint64_t id = 0;
    return recorded_file_id(o.meta, id) ? id : 0;
}

fs::fs_err put_stream(drive_rig& r, const std::string& key, const std::string& name, const std::string& data)
{
    fs::fs_err got = fs::fs_err::io;
    bool fired = false;
    r.b->write_stream(r.w, r.s, key, name, data, false, [&](fs::fs_err e) { got = e; fired = true; });
    REQUIRE(r.until([&] { return fired; }));
    return got;
}
}   // namespace

TEST_CASE("the id an open reads from a renamed file's header is the one the index has, a header stream written or not")
{
    drive_rig r;
    // A file a drive made, and one S3 put: renamed, each header says the id the file had.
    make(r, "made.exe", "made by the drive");
    REQUIRE(r.put("put.exe", "put over S3") == st::ok);
    for (const std::string name : {"made", "put"})
    {
        INFO(name);
        const fs::node before = r.stat(name + ".exe");
        REQUIRE(r.move(name + ".exe", name + "2.exe") == fs::fs_err::ok);
        CHECK(r.stat(name + "2.exe").file_id == before.file_id);
        CHECK(header_id(r, name + "2.exe") == before.file_id);
        // The Finder's info, kept in the header's fs part: the id stays beside it.
        REQUIRE(put_stream(r, name + "2.exe", "AFP_AfpInfo", std::string(60, 'i')) == fs::fs_err::ok);
        CHECK(r.stat(name + "2.exe").file_id == before.file_id);
        CHECK(header_id(r, name + "2.exe") == before.file_id);
        // Renamed again, and its stream written again.
        REQUIRE(r.move(name + "2.exe", name + "3.exe") == fs::fs_err::ok);
        REQUIRE(put_stream(r, name + "3.exe", "AFP_AfpInfo", std::string(60, 'j')) == fs::fs_err::ok);
        CHECK(header_id(r, name + "3.exe") == before.file_id);
        CHECK(r.key_of_id(before.file_id, before.generation) == std::pair{fs::fs_err::ok, name + "3.exe"});
    }
}
