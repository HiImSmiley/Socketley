// runtime/sql/db_storage: one database on the disk, without a ring -- commits read back by new snapshots and not by
// older ones, a crash at any point recovered from `control` and the log, checkpoints, freed pages reused so churn does
// not grow the file, the version store a held snapshot keeps, and a damaged page refusing what reads it.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <fcntl.h>
#include <unistd.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <map>
#include <memory>
#include <random>
#include <string>
#include <vector>

#include "runtime/sql/db_buffer.h"
#include "runtime/sql/db_keys.h"
#include "runtime/sql/db_shared.h"
#include "runtime/sql/db_storage.h"
#include "shared/loop/event_loop.h"
#include "shared/loop/file_io.h"

namespace db = socketley::sql::db;
namespace fs = std::filesystem;

namespace
{

struct tmpdir
{
    std::string path;
    tmpdir()
    {
        char t[] = "/tmp/sqldb-store-XXXXXX";
        path = ::mkdtemp(t);
        path += "/db";
    }
    ~tmpdir() { fs::remove_all(fs::path(path).parent_path()); }
};

std::unique_ptr<db::disk_store> open_store(const std::string& dir, uint64_t ckpt = 64u << 20, size_t cache = 4u << 20,
                                           bool lazy = false)
{
    auto s = std::make_unique<db::disk_store>();
    db::disk_store::options o;
    o.dir = dir;
    o.cache_bytes = cache;
    o.checkpoint_bytes = ckpt;
    // A test of lost bundles syncs; one of the trees' and the pages' recovery need not wait for the disk, since a
    // process that dies keeps what it wrote in the page cache.
    o.sync_each_commit = !lazy;
    o.checkpoint_born_share = lazy ? 0 : 2;
    std::string why;
    REQUIRE_MESSAGE(s->open(o, nullptr, why), why);
    return s;
}

std::string key(int64_t i)
{
    std::string k;
    db::keys::put_int(k, i);
    return k;
}

bool commit(db::disk_store& s, db::commit c)
{
    bool ok = false, called = false;
    std::vector<db::commit> v;
    v.push_back(std::move(c));
    s.commit(std::move(v), [&](bool r, std::vector<uint64_t>) {
        ok = r;
        called = true;
    });
    REQUIRE(called);   // without a ring every commit is answered inside the call
    return ok;
}

std::map<std::string, std::string> scan(db::disk_store& s, const db::snapshot& at, db::tree_id t)
{
    std::map<std::string, std::string> out;
    auto c = s.scan(at, t, {}, false);
    std::string_view k;
    db::row_view r;
    for (;;)
    {
        const db::step st = c->next(k, r);
        if (st == db::step::end)
            break;
        if (st == db::step::wait)
        {
            // Without a ring the page is read inside when_ready.
            c->when_ready([] {});
            continue;
        }
        REQUIRE(st == db::step::row);
        out[std::string(k)] = std::string(r.bytes);
    }
    return out;
}

}   // namespace

TEST_CASE("a commit is read by snapshots taken after it and not by one taken before")
{
    tmpdir d;
    auto s = open_store(d.path);
    const db::tree_id t = s->new_tree();
    db::commit c;
    c.txid = 1;
    c.created = {t};
    c.changes.push_back({t, key(1), std::string("one")});
    c.changes.push_back({t, key(2), std::string("two")});
    db::snapshot before = s->latest();
    REQUIRE(commit(*s, std::move(c)));
    db::snapshot after = s->latest();
    db::row_view r;
    CHECK(s->get(before, t, key(1), r, nullptr) == db::step::end);
    REQUIRE(s->get(after, t, key(1), r, nullptr) == db::step::row);
    CHECK(r.bytes == "one");
    CHECK(r.commit_ts == after.at().commit_ts);
    uint64_t ts = 0;
    REQUIRE(s->newest_ts(t, key(2), ts, nullptr) == db::step::row);
    CHECK(ts == after.at().commit_ts);
    REQUIRE(s->newest_ts(t, key(3), ts, nullptr) == db::step::row);
    CHECK(ts == 0);
    // A delete and a replace in one commit.
    db::commit c2;
    c2.changes.push_back({t, key(1), std::nullopt});
    c2.changes.push_back({t, key(2), std::string("deux")});
    REQUIRE(commit(*s, std::move(c2)));
    db::snapshot third = s->latest();
    CHECK(scan(*s, third, t) == std::map<std::string, std::string>{{key(2), "deux"}});
    CHECK(scan(*s, after, t).size() == 2);   // the older snapshot still reads both
}

TEST_CASE("a crash at any point comes back as the last answered commit left it, through checkpoints and the log")
{
    tmpdir d;
    std::map<std::string, std::string> want;
    db::tree_id t = 0;
    std::mt19937 rng(5);
    for (int life = 0; life < 6; ++life)
    {
        // Small checkpoints, so some lives end between one and the next and some right after one.
        // A cache of 64 frames, so dirty pages are written early between checkpoints too, and a checkpoint every
        // megabyte of log, so a life ends between two of them with early writes on the disk.
        auto s = open_store(d.path, 1u << 20, 512u << 10, true);
        if (life == 0)
        {
            t = s->new_tree();
            db::commit c;
            c.created = {t};
            REQUIRE(commit(*s, std::move(c)));
        }
        else
        {
            db::snapshot now = s->latest();
            REQUIRE(scan(*s, now, t) == want);
        }
        for (int i = 0; i < 300; ++i)
        {
            db::commit c;
            for (int j = 0; j < 1 + static_cast<int>(rng() % 40); ++j)
            {
                const int64_t k = static_cast<int64_t>(rng() % 30000);
                if (rng() % 5 == 0)
                {
                    c.changes.push_back({t, key(k), std::nullopt});
                    want.erase(key(k));
                }
                else
                {
                    const std::string v(rng() % 200, static_cast<char>('a' + rng() % 26));
                    c.changes.push_back({t, key(k), v});
                    want[key(k)] = v;
                }
            }
            REQUIRE(commit(*s, std::move(c)));
            if (i % 5 == 0)
                s->tick();
        }
        MESSAGE("life ", life, ": checkpoints ", s->checkpoints(), " evictions ", s->pool().evictions(), " dirty ",
                s->pool().dirty_count(), " resident ", s->pool().resident(), " file pages ", s->pool().file_pages());
        // The process dies: the store goes without a checkpoint, and nothing of it reaches the disk after this.
        s.reset();
    }
    auto s = open_store(d.path);
    db::snapshot now = s->latest();
    CHECK(scan(*s, now, t) == want);
}

TEST_CASE("pages freed by later commits are reused: churn over one set of keys does not grow the file")
{
    tmpdir d;
    auto s = open_store(d.path, 256u << 10);
    const db::tree_id t = s->new_tree();
    {
        db::commit c;
        c.created = {t};
        REQUIRE(commit(*s, std::move(c)));
    }
    uint32_t after_first = 0;
    for (int round = 0; round < 40; ++round)
    {
        for (int i = 0; i < 2000; i += 100)
        {
            db::commit c;
            for (int j = i; j < i + 100; ++j)
                c.changes.push_back({t, key(j), std::string(100, static_cast<char>('a' + round % 26))});
            REQUIRE(commit(*s, std::move(c)));
        }
        s->tick();
        bool ok = false;
        s->checkpoint([&](bool r) { ok = r; });
        REQUIRE(ok);
        if (round == 2)
            after_first = s->pool().file_pages();
    }
    MESSAGE("file pages after 3 rounds ", after_first, ", after 40 ", s->pool().file_pages());
    CHECK(s->pool().file_pages() <= after_first * 2);
}

TEST_CASE("a held snapshot keeps the pages it reads; letting it go frees them")
{
    tmpdir d;
    auto s = open_store(d.path);
    const db::tree_id t = s->new_tree();
    db::commit c;
    c.created = {t};
    for (int i = 0; i < 1000; ++i)
        c.changes.push_back({t, key(i), std::string(100, 'x')});
    REQUIRE(commit(*s, std::move(c)));
    bool ok = false;
    s->checkpoint([&](bool r) { ok = r; });
    REQUIRE(ok);
    auto held = std::make_unique<db::snapshot>(s->latest());
    const uint64_t ts = held->at().commit_ts;
    for (int round = 0; round < 5; ++round)
    {
        db::commit u;
        for (int i = 0; i < 1000; ++i)
            u.changes.push_back({t, key(i), std::string(100, static_cast<char>('a' + round))});
        REQUIRE(commit(*s, std::move(u)));
        s->checkpoint([&](bool r) { ok = r; });
    }
    CHECK(s->retained_bytes() > 0);
    CHECK(s->oldest_snapshot_ts() == ts);
    CHECK(scan(*s, *held, t).begin()->second == std::string(100, 'x'));
    held.reset();
    CHECK(s->retained_bytes() == 0);
    CHECK(s->oldest_snapshot_ts() == 0);
}

TEST_CASE("pages waiting only for the checkpoint are no snapshot's: a reader of the newest state holds none")
{
    tmpdir d;
    auto s = open_store(d.path);
    const db::tree_id t = s->new_tree();
    db::commit c;
    c.created = {t};
    for (int i = 0; i < 1000; ++i)
        c.changes.push_back({t, key(i), std::string(100, 'x')});
    REQUIRE(commit(*s, std::move(c)));
    bool ok = false;
    s->checkpoint([&](bool r) { ok = r; });
    REQUIRE(ok);
    // A rewrite of every row replaces the pages; no checkpoint has passed it yet.
    db::commit u;
    for (int i = 0; i < 1000; ++i)
        u.changes.push_back({t, key(i), std::string(100, 'y')});
    REQUIRE(commit(*s, std::move(u)));
    auto now = std::make_unique<db::snapshot>(s->latest());
    CHECK(s->retained_bytes() == 0);
    // The same rewrite again, now past a checkpoint: what `now` reads is held for it alone.
    db::commit v;
    for (int i = 0; i < 1000; ++i)
        v.changes.push_back({t, key(i), std::string(100, 'z')});
    REQUIRE(commit(*s, std::move(v)));
    s->checkpoint([&](bool r) { ok = r; });
    REQUIRE(ok);
    CHECK(s->retained_bytes() > 0);
    now.reset();
    CHECK(s->retained_bytes() == 0);
}

TEST_CASE("a checkpoint of thousands of dirty pages on the ring keeps at most max_writes of them in it at once")
{
    // A small ring, as a runtime's is small beside a checkpoint after a bulk load: its completion queue holds 128.
    struct rig : io_handler
    {
        event_loop loop{64};
        std::unique_ptr<socketley::file_io> io;
        void on_cqe(struct io_uring_cqe* cqe) override
        {
            auto* req = static_cast<io_request*>(io_uring_cqe_get_data(cqe));
            if (req && socketley::file_io::owns_type(req->type))
                io->on_cqe(cqe);
        }
    } r;
    REQUIRE(r.loop.init());
    r.io = std::make_unique<socketley::file_io>(r.loop, &r);
    tmpdir d;
    auto s = std::make_unique<db::disk_store>();
    db::disk_store::options o;
    o.dir = d.path;
    o.cache_bytes = 256u << 20;
    o.checkpoint_bytes = 1ull << 40;
    o.checkpoint_born_share = 0;
    std::string why;
    REQUIRE_MESSAGE(s->open(o, r.io.get(), why), why);
    // The first checkpoint, which open() starts on the ring, ends before the one this test watches.
    for (int i = 0; i < 20000 && s->checkpointing(); ++i)
        r.loop.poll_completions(1);
    REQUIRE_FALSE(s->checkpointing());
    const auto until = [&](const bool& flag) {
        for (int i = 0; i < 20000 && !flag; ++i)
            r.loop.poll_completions(1);
        return flag;
    };
    const db::tree_id t = s->new_tree();
    db::commit c;
    c.created = {t};
    for (int i = 0; i < 40000; ++i)
        c.changes.push_back({t, key(i), std::string(400, 'x')});
    std::vector<db::commit> v;
    v.push_back(std::move(c));
    bool committed = false, ok = false;
    s->commit(std::move(v), [&](bool r2, std::vector<uint64_t>) {
        ok = r2;
        committed = true;
    });
    REQUIRE(until(committed));
    REQUIRE(ok);
    REQUIRE(s->pool().dirty_count() > 1500);
    bool written = false;
    ok = false;
    s->checkpoint([&](bool r2) {
        ok = r2;
        written = true;
    });
    size_t most = r.io->inflight();
    for (int i = 0; i < 20000 && !written; ++i)
    {
        r.loop.poll_completions(1);
        most = std::max(most, r.io->inflight());
    }
    CHECK(written);
    CHECK(ok);
    MESSAGE("most file operations in the ring at once: ", most);
    // The bound itself, not the constant: a pool that lifts it fails here.
    CHECK(most <= 256 + 2);
    CHECK(s->pool().dirty_count() == 0);
    CHECK(scan(*s, s->latest(), t).size() == 40000);
}

TEST_CASE("dropping a tree takes its root out of the catalog; later snapshots do not see it")
{
    tmpdir d;
    auto s = open_store(d.path);
    const db::tree_id t = s->new_tree();
    db::commit c;
    c.created = {t};
    for (int i = 0; i < 500; ++i)
        c.changes.push_back({t, key(i), std::string(50, 'y')});
    REQUIRE(commit(*s, std::move(c)));
    db::snapshot with = s->latest();
    db::commit d2;
    d2.dropped = {t};
    REQUIRE(commit(*s, std::move(d2)));
    db::snapshot without = s->latest();
    db::row_view r;
    CHECK(s->get(without, t, key(1), r, nullptr) == db::step::end);
    CHECK(s->get(with, t, key(1), r, nullptr) == db::step::row);
}

TEST_CASE("a dropped tree not in memory is read a level per try, not a page per try, and its pages are freed")
{
    // DROP TABLE of a sysbench table (1M rows) took 100 s when each try of the apply brought one page and began again.
    tmpdir d;
    const db::tree_id t = [&] {
        auto s = open_store(d.path);
        const db::tree_id id = s->new_tree();
        db::commit c;
        c.created = {id};
        for (int i = 0; i < 20000; ++i)
            c.changes.push_back({id, key(i), std::string(300, static_cast<char>('a' + i % 26))});
        REQUIRE(commit(*s, std::move(c)));
        bool ok = false;
        s->checkpoint([&](bool r) { ok = r; });
        REQUIRE(ok);
        return id;
    }();
    // Opened again with a cache of 64 frames: the tree's ~900 pages are on the disk alone.
    auto s = open_store(d.path, 64u << 20, 512u << 10);
    const size_t free_before = s->pool().free_count();
    db::commit c;
    c.dropped = {t};
    REQUIRE(commit(*s, std::move(c)));
    MESSAGE("apply tries ", s->commit_timing().apply_tries, ", pages read ", s->pool().reads());
    CHECK(s->commit_timing().apply_tries <= 6);
    bool ok = false;
    s->checkpoint([&](bool r) { ok = r; });
    REQUIRE(ok);
    MESSAGE("free pages ", free_before, " -> ", s->pool().free_count());
    CHECK(s->pool().free_count() >= free_before + 750);
    db::row_view r;
    CHECK(s->get(s->latest(), t, key(1), r, nullptr) == db::step::end);
}

TEST_CASE("a damaged page reached from control breaks the database with its number instead of reading it")
{
    tmpdir d;
    db::tree_id t = 0;
    {
        auto s = open_store(d.path, 64u << 20, 1u << 20);
        t = s->new_tree();
        db::commit c;
        c.created = {t};
        for (int i = 0; i < 3000; ++i)
            c.changes.push_back({t, key(i), std::string(100, 'z')});
        REQUIRE(commit(*s, std::move(c)));
        bool ok = false;
        s->checkpoint([&](bool r) { ok = r; });
        REQUIRE(ok);
        s->close();
    }
    // Every page of the file damaged in its middle: whatever the next read takes is refused.
    {
        const std::string data = d.path + "/data";
        std::FILE* f = std::fopen(data.c_str(), "r+b");
        REQUIRE(f);
        const auto size = fs::file_size(data);
        for (size_t p = 0; p * db::page_size < size; ++p)
        {
            std::fseek(f, static_cast<long>(p * db::page_size + 4000), SEEK_SET);
            std::fputc('!', f);
        }
        std::fclose(f);
    }
    auto s = open_store(d.path, 64u << 20, 1u << 20);
    db::snapshot now = s->latest();
    db::row_view r;
    db::step st = s->get(now, t, key(5), r, [] {});
    if (st == db::step::wait)
        st = s->get(now, t, key(5), r, [] {});
    CHECK(st == db::step::error);
    CHECK(s->broken().find("damaged") != std::string::npos);
}

TEST_CASE("two writes of one page are never in the ring together, so the later bytes are the ones on the disk")
{
    struct rig : io_handler
    {
        event_loop loop{64};
        std::unique_ptr<socketley::file_io> io;
        void on_cqe(struct io_uring_cqe* cqe) override
        {
            auto* req = static_cast<io_request*>(io_uring_cqe_get_data(cqe));
            if (req && socketley::file_io::owns_type(req->type))
                io->on_cqe(cqe);
        }
    } r;
    REQUIRE(r.loop.init());
    r.io = std::make_unique<socketley::file_io>(r.loop, &r);
    tmpdir d;
    fs::create_directories(d.path);
    db::buffer_pool pool(16u << 20);
    std::string why;
    REQUIRE_MESSAGE(pool.open(d.path + "/data", 0, {}, r.io.get(), why), why);
    // A fresh page written early, changed in place, then written again by a checkpoint.
    db::page_no p = 0;
    char* bytes = pool.fresh(p);
    REQUIRE(bytes);
    std::memset(bytes, 'A', db::page_size);
    int done = 0;
    pool.write(p, [&](bool ok) { done += ok; });
    std::memset(bytes, 'B', db::page_size);
    pool.write(p, [&](bool ok) { done += ok; });
    CHECK(r.io->inflight() == 1);
    for (int i = 0; i < 20000 && done < 2; ++i)
        r.loop.poll_completions(1);
    REQUIRE(done == 2);
    pool.close();
    std::string on_disk(db::page_size, '\0');
    const int fd = ::open((d.path + "/data").c_str(), O_RDONLY);
    REQUIRE(fd >= 0);
    REQUIRE(::pread(fd, on_disk.data(), on_disk.size(), static_cast<off_t>(p) * db::page_size) ==
            static_cast<ssize_t>(db::page_size));
    ::close(fd);
    CHECK(on_disk == std::string(db::page_size, 'B'));
}

// pgbench -i -s 100 on three nodes: the primary key's apply asked for ~130k missing leaves at once, each read in a
// frame of its own on the ring, +1.1 GB on every node for 25 s beside a full 1 GB cache (2026-12-07).
TEST_CASE("a pool asked for far more pages than it reads at once keeps max_reads on the ring and reads them all")
{
    struct rig : io_handler
    {
        event_loop loop{1024};
        std::unique_ptr<socketley::file_io> io;
        void on_cqe(struct io_uring_cqe* cqe) override
        {
            auto* req = static_cast<io_request*>(io_uring_cqe_get_data(cqe));
            if (req && socketley::file_io::owns_type(req->type))
                io->on_cqe(cqe);
        }
    } r;
    REQUIRE(r.loop.init());
    r.io = std::make_unique<socketley::file_io>(r.loop, &r);
    tmpdir d;
    fs::create_directories(d.path);
    constexpr db::page_no pages = 1200;
    {
        const int fd = ::open((d.path + "/data").c_str(), O_CREAT | O_WRONLY, 0600);
        REQUIRE(fd >= 0);
        alignas(64) static char f[db::page_size];
        for (db::page_no p = 1; p <= pages; ++p)
        {
            db::page_builder b(f);
            b.init(db::page_kind::leaf, p);
            const std::string text = "row " + std::to_string(p);
            db::leaf_row row;
            row.inline_bytes = text;
            row.total = static_cast<uint32_t>(text.size());
            REQUIRE(b.insert_leaf(0, "k", row));
            b.seal(1);
            REQUIRE(::pwrite(fd, f, db::page_size, static_cast<off_t>(p) * db::page_size) ==
                    static_cast<ssize_t>(db::page_size));
        }
        ::close(fd);
    }
    db::buffer_pool pool(64 * db::page_size);
    std::string why;
    REQUIRE_MESSAGE(pool.open(d.path + "/data", pages + 1, {}, r.io.get(), why), why);
    size_t done = 0, bad = 0;
    for (db::page_no p = 1; p <= pages; ++p)
        pool.fetch(p, [&](bool ok, const std::string&) { ok ? ++done : ++bad; });
    CHECK(pool.reads_out() <= db::buffer_pool::max_reads);
    CHECK(pool.loading() == pages);
    size_t most = 0;
    for (int i = 0; i < 200000 && done + bad < pages; ++i)
    {
        r.loop.poll_completions(1);
        most = std::max(most, pool.reads_out());
    }
    CHECK(most <= db::buffer_pool::max_reads);
    CHECK(done == pages);
    CHECK(bad == 0);
    CHECK(pool.loading() == 0);
    CHECK(pool.reads_out() == 0);
}

// W4 at 100 WH grew a worker to 5.6 GB at --cache 3G: frames from the heap, evicted at random among a statement's
// short-lived allocations, left holes the heap could neither fill nor give back (1.55 GB held, 0.58 GB in use).
TEST_CASE("the pool's frames up to its bound lie in one mapping and are reused after eviction")
{
    tmpdir d;
    fs::create_directories(d.path);
    constexpr size_t frames = 128;
    db::buffer_pool pool(frames * db::page_size);
    std::string why;
    REQUIRE_MESSAGE(pool.open(d.path + "/data", 0, {}, nullptr, why), why);
    std::vector<db::page_no> pages;
    std::vector<uintptr_t> at;
    for (size_t i = 0; i < frames; ++i)
    {
        db::page_no p = 0;
        at.push_back(reinterpret_cast<uintptr_t>(pool.fresh(p)));
        pages.push_back(p);
    }
    const auto [lo, hi] = std::minmax_element(at.begin(), at.end());
    CHECK(*hi - *lo == (frames - 1) * db::page_size);
    // Half the pages freed and as many made again: the new ones take the freed frames.
    pool.release(std::vector<db::page_no>(pages.begin(), pages.begin() + frames / 2));
    size_t inside = 0;
    for (size_t i = 0; i < frames / 2; ++i)
    {
        db::page_no p = 0;
        const auto a = reinterpret_cast<uintptr_t>(pool.fresh(p));
        if (a >= *lo && a <= *hi && (a - *lo) % db::page_size == 0)
            ++inside;
    }
    CHECK(inside == frames / 2);
    // Past the bound a frame still comes, from the heap.
    db::page_no p = 0;
    CHECK(pool.fresh(p) != nullptr);
    CHECK(pool.resident() == frames + 1);
}

TEST_CASE("a row of any length up to three pages reads back whole, also replaced by one of another length")
{
    tmpdir d;
    auto s = open_store(d.path);
    const db::tree_id t = s->new_tree();
    db::commit c;
    c.created = {t};
    REQUIRE(commit(*s, std::move(c)));
    int wrong = 0;
    std::string first_bad;
    for (size_t n = 7000; n < 26000 && wrong < 5; n += 13)
    {
        std::string row(n, '\0');
        for (size_t i = 0; i < n; ++i)
            row[i] = static_cast<char>('a' + (i * 7 + n) % 26);
        db::commit u;
        u.changes.push_back({t, key(1), row});
        REQUIRE(commit(*s, std::move(u)));
        const auto got = scan(*s, s->latest(), t);
        if (got.size() != 1 || got.begin()->second != row)
        {
            ++wrong;
            if (first_bad.empty())
                first_bad = std::to_string(n) + " (got " + std::to_string(got.empty() ? 0 : got.begin()->second.size()) + ")";
        }
    }
    INFO(first_bad);
    CHECK(wrong == 0);
}

TEST_CASE("page 0 is never a page of a tree, so a chain whose next page it would be is not cut there")
{
    // The new catalog's first root is page 0; once replaced and checkpointed it was the lowest free page, and a row's
    // last overflow page written first took it, leaving the page before it with link 0, the chain's end.
    tmpdir d;
    auto s = open_store(d.path);
    const db::tree_id t = s->new_tree();
    db::commit c;
    c.created = {t};
    REQUIRE(commit(*s, std::move(c)));
    for (int round = 0; round < 4; ++round)
    {
        bool ok = false;
        s->checkpoint([&](bool r) { ok = r; });
        REQUIRE(ok);
        const size_t n = db::inline_max + db::overflow_capacity + 100 + static_cast<size_t>(round) * 700;
        std::string row(n, '\0');
        for (size_t i = 0; i < n; ++i)
            row[i] = static_cast<char>('a' + (i * 7 + n) % 26);
        db::commit u;
        u.changes.push_back({t, key(round), row});
        REQUIRE(commit(*s, std::move(u)));
        const auto got = scan(*s, s->latest(), t);
        REQUIRE(got.count(key(round)));
        CHECK(got.at(key(round)).size() == n);
        CHECK(got.at(key(round)) == row);
    }
}

TEST_CASE("a page the running checkpoint reaches is not reused while it runs, though no checkpoint was durable before")
{
    // Pages made since the last durable checkpoint and replaced are freed without one (never written), except those
    // the checkpoint under way writes: reused meanwhile, it would write another page's bytes where its root points.
    struct rig : io_handler
    {
        event_loop loop{64};
        std::unique_ptr<socketley::file_io> io;
        bool hold = false;
        std::vector<io_uring_cqe> held;
        void on_cqe(struct io_uring_cqe* cqe) override
        {
            auto* req = static_cast<io_request*>(io_uring_cqe_get_data(cqe));
            if (!req || !socketley::file_io::owns_type(req->type))
                return;
            if (hold && req->type == op_file_write)
                held.push_back(*cqe);
            else
                io->on_cqe(cqe);
        }
    } r;
    REQUIRE(r.loop.init());
    r.io = std::make_unique<socketley::file_io>(r.loop, &r);
    tmpdir d;
    auto s = std::make_unique<db::disk_store>();
    db::disk_store::options o;
    o.dir = d.path;
    o.cache_bytes = 256u << 20;
    o.checkpoint_bytes = 1ull << 40;
    o.checkpoint_born_share = 0;
    // Answers without the disk; the checkpoint's writes are held back while the rewrites below are applied.
    o.sync_each_commit = false;
    std::string why;
    REQUIRE_MESSAGE(s->open(o, r.io.get(), why), why);
    // The first checkpoint, which open() starts on the ring, ends before the one this test watches.
    for (int i = 0; i < 20000 && s->checkpointing(); ++i)
        r.loop.poll_completions(1);
    REQUIRE_FALSE(s->checkpointing());
    const db::tree_id t = s->new_tree();
    // A large apply gives the loop back between its spans, so its answer comes in a later turn.
    const auto put = [&](db::commit c) {
        bool ok = false, called = false;
        std::vector<db::commit> v;
        v.push_back(std::move(c));
        s->commit(std::move(v), [&](bool x, std::vector<uint64_t>) {
            ok = x;
            called = true;
        });
        for (int i = 0; i < 20000 && !called; ++i)
            r.loop.poll_completions(1);
        return called && ok;
    };
    std::map<std::string, std::string> want;
    {
        db::commit c;
        c.created = {t};
        for (int i = 0; i < 20000; ++i)
        {
            c.changes.push_back({t, key(i), std::string(400, 'a')});
            want[key(i)] = std::string(400, 'a');
        }
        REQUIRE(put(std::move(c)));
    }
    bool written = false, ok = false;
    s->checkpoint([&](bool r2) {
        ok = r2;
        written = true;
    });
    // Every other row rewritten twice while the checkpoint's writes wait in the ring: the second rewrite takes the
    // pages the first one freed, when it frees them.  The rows left alone come from the checkpoint's pages alone.
    r.hold = true;
    for (const char v : {'b', 'c'})
    {
        db::commit c;
        for (int i = 0; i < 20000; i += 2)
        {
            c.changes.push_back({t, key(i), std::string(300, v)});
            want[key(i)] = std::string(300, v);
        }
        REQUIRE(put(std::move(c)));
    }
    CHECK_FALSE(written);
    r.hold = false;
    auto held = std::move(r.held);
    for (auto& c : held)
        r.io->on_cqe(&c);
    for (int i = 0; i < 20000 && !written; ++i)
        r.loop.poll_completions(1);
    REQUIRE(written);
    REQUIRE(ok);
    // The process dies after the checkpoint: recovery starts from its root and replays the two rewrites.
    s.reset();
    auto back = open_store(d.path);
    CHECK(scan(*back, back->latest(), t) == want);
}

// W3 oltp_read_write hung every client in COMMIT (2026-12-04): commits that became durable while an apply read its
// pages were passed over, and the apply that went on after the reads stopped at its own batch.
TEST_CASE("commits made durable while an apply reads its pages are applied and answered once the reads end")
{
    // The rig holds the page reads back while it says so, as a slow disk would, and lets everything else through.
    struct rig : io_handler
    {
        event_loop loop{64};
        std::unique_ptr<socketley::file_io> io;
        bool hold = false;
        std::vector<io_uring_cqe> held;
        void on_cqe(struct io_uring_cqe* cqe) override
        {
            auto* req = static_cast<io_request*>(io_uring_cqe_get_data(cqe));
            if (!req || !socketley::file_io::owns_type(req->type))
                return;
            if (hold && req->type == op_file_read)
                held.push_back(*cqe);
            else
                io->on_cqe(cqe);
        }
    } r;
    REQUIRE(r.loop.init());
    r.io = std::make_unique<socketley::file_io>(r.loop, &r);
    tmpdir d;
    // A tree eight times the cache, written without the ring, then opened on it with all its leaves on the disk.
    db::tree_id t = 0;
    {
        auto w = open_store(d.path, 1ull << 40, 64u << 20);
        t = w->new_tree();
        db::commit c;
        c.created = {t};
        for (int i = 0; i < 40000; ++i)
            c.changes.push_back({t, key(i), std::string(200, 'x')});
        REQUIRE(commit(*w, std::move(c)));
        bool written = false;
        w->checkpoint([&](bool ok) { written = ok; });
        REQUIRE(written);
    }
    auto s = std::make_unique<db::disk_store>();
    db::disk_store::options o;
    o.dir = d.path;
    o.cache_bytes = 1u << 20;
    o.checkpoint_bytes = 1ull << 40;
    o.checkpoint_born_share = 0;
    o.sync_each_commit = true;
    std::string why;
    REQUIRE_MESSAGE(s->open(o, r.io.get(), why), why);
    const auto until = [&](const auto& done) {
        for (int i = 0; i < 20000 && !done(); ++i)
            r.loop.poll_completions(1);
        return done();
    };
    const auto put = [&](std::vector<db::change> changes, int& answered) {
        db::commit c;
        c.changes = std::move(changes);
        std::vector<db::commit> v;
        v.push_back(std::move(c));
        s->commit(std::move(v), [&answered](bool ok, std::vector<uint64_t>) { answered += ok ? 1 : 100; });
    };
    REQUIRE(s->pool().resident() < 64);
    // One commit whose leaf is out of memory, applied at once while its sync runs: its reads are held.
    r.hold = true;
    int first = 0;
    put({{t, key(20000), std::string(200, 'a')}}, first);
    REQUIRE(until([&] { return !r.held.empty(); }));
    // Two more behind it, their syncs done while the reads are still held.
    int later = 0;
    put({{t, key(20001), std::string(200, 'b')}}, later);
    put({{t, key(39999), std::string(200, 'c')}}, later);
    REQUIRE(until([&] { return s->commit_queue().not_durable == 0; }));
    CHECK(first == 0);
    CHECK(later == 0);
    // The reads end, and nothing else happens: no commit comes after them to call the store again.
    r.hold = false;
    auto held = std::move(r.held);
    for (auto& c : held)
        r.io->on_cqe(&c);
    CHECK(until([&] { return first != 0 && later == 2; }));
    CHECK(first == 1);
    CHECK(later == 2);
    CHECK(s->commit_queue().jobs == 0);
    // Read back on the ring: a page out of memory is waited for in the loop, as scan() waits without one.
    std::map<std::string, std::string> all;
    {
        auto c = s->scan(s->latest(), t, {}, false);
        std::string_view k;
        db::row_view rv;
        for (;;)
        {
            const db::step st = c->next(k, rv);
            if (st == db::step::end)
                break;
            if (st == db::step::wait)
            {
                bool ready = false;
                c->when_ready([&ready] { ready = true; });
                REQUIRE(until([&] { return ready; }));
                continue;
            }
            REQUIRE(st == db::step::row);
            all[std::string(k)] = std::string(rv.bytes);
        }
    }
    CHECK(all.size() == 40000);
    CHECK(all.at(key(20000)) == std::string(200, 'a'));
    CHECK(all.at(key(20001)) == std::string(200, 'b'));
    CHECK(all.at(key(39999)) == std::string(200, 'c'));
}

namespace
{

// A Raft group stand-in: each proposal takes the next index in term 1 and is kept, nothing is committed by itself.
struct fake_log final : db::replicated_log
{
    uint64_t next = 1;
    std::vector<std::string> bundles;
    // Each entry proposed with its kind; a bundle in pieces is in `bundles` whole once its last piece is.
    struct entry
    {
        uint64_t index{0};
        char kind{0};
        std::string bytes;
    };
    std::vector<entry> entries;
    std::string open;
    size_t room_left = SIZE_MAX;
    bool propose(std::string bundle, uint64_t& index, uint64_t& term, std::string&, std::string&) override
    {
        index = next++;
        term = 1;
        entries.push_back({index, 'B', bundle});
        bundles.push_back(std::move(bundle));
        return true;
    }
    bool propose_piece(std::string piece, char kind, uint64_t& index, uint64_t& term, std::string&,
                       std::string&) override
    {
        index = next++;
        term = 1;
        if (kind == 'B' || kind == 'F')
            open.clear();
        if (kind != 'R')
            open += piece;
        entries.push_back({index, kind, piece});
        if (kind == 'B' || kind == 'L')
            bundles.push_back(std::exchange(open, {}));
        return true;
    }
    size_t room() const override { return room_left; }
    void checkpointed(uint64_t) override {}
    bool leads() const override { return true; }
    std::string leader() const override { return {}; }
    void read_index(std::function<void(bool)> done) override { done(true); }
};

std::unique_ptr<db::disk_store> open_replicated(const std::string& dir, fake_log& log)
{
    auto s = std::make_unique<db::disk_store>();
    db::disk_store::options o;
    o.dir = dir;
    o.cache_bytes = 4u << 20;
    o.replicated = &log;
    std::string why;
    REQUIRE_MESSAGE(s->open(o, nullptr, why), why);
    return s;
}

}   // namespace

// A commit of a million rows held the loop 200 ms putting each key into the map of rows on their way (W14, 2026-12-07);
// one of many changes in key order is looked up in its job instead.
TEST_CASE("the rows of a large commit on their way are found by key and by prefix, a later commit's where both hold a key")
{
    struct rig : io_handler
    {
        event_loop loop{64};
        std::unique_ptr<socketley::file_io> io;
        void on_cqe(struct io_uring_cqe* cqe) override
        {
            auto* req = static_cast<io_request*>(io_uring_cqe_get_data(cqe));
            if (req && socketley::file_io::owns_type(req->type))
                io->on_cqe(cqe);
        }
    } r;
    REQUIRE(r.loop.init());
    r.io = std::make_unique<socketley::file_io>(r.loop, &r);
    tmpdir d;
    auto s = std::make_unique<db::disk_store>();
    db::disk_store::options o;
    o.dir = d.path;
    o.cache_bytes = 64u << 20;
    o.checkpoint_bytes = 1ull << 40;
    o.checkpoint_born_share = 0;
    // Each commit waits for its sync on the ring, so both below are on their way together.
    o.sync_each_commit = true;
    std::string why;
    REQUIRE_MESSAGE(s->open(o, r.io.get(), why), why);
    const db::tree_id t = s->new_tree();
    int answered = 0;
    const auto put = [&](db::commit c) {
        std::vector<db::commit> v;
        v.push_back(std::move(c));
        s->commit(std::move(v), [&answered](bool ok, std::vector<uint64_t>) { answered += ok ? 1 : 100; });
    };
    db::commit big;
    big.created = {t};
    for (int i = 0; i < 2000; ++i)
        big.changes.push_back({t, key(i), std::string("a")});
    put(std::move(big));
    db::commit small;
    small.changes.push_back({t, key(5), std::string("b")});
    small.changes.push_back({t, key(3000), std::nullopt});
    put(std::move(small));
    REQUIRE(answered == 0);
    uint64_t big_ts = 0, small_ts = 0, ts = 0;
    REQUIRE(s->newest_ts(t, key(1999), big_ts, nullptr) == db::step::row);
    REQUIRE(s->newest_ts(t, key(5), small_ts, nullptr) == db::step::row);
    CHECK(big_ts != 0);
    CHECK(small_ts > big_ts);
    REQUIRE(s->newest_ts(t, key(3000), ts, nullptr) == db::step::row);
    CHECK(ts == small_ts);
    std::map<std::string, std::optional<std::string>> seen;
    size_t calls = 0;
    s->pending(t, {}, false, [&](const db::store::pending_row& p) {
        ++calls;
        seen[std::string(p.key)] = *p.row;
        return true;
    });
    CHECK(calls == 2001);
    CHECK(seen.size() == 2001);
    CHECK(seen[key(5)] == std::optional<std::string>("b"));
    CHECK(seen[key(6)] == std::optional<std::string>("a"));
    CHECK(seen[key(3000)] == std::nullopt);
    std::vector<std::string> exact;
    s->pending(t, key(5), true, [&](const db::store::pending_row& p) {
        exact.push_back(p.row->value_or("-"));
        CHECK(p.commit_ts == small_ts);
        return true;
    });
    CHECK(exact == std::vector<std::string>{"b"});
    exact.clear();
    s->pending(t, key(2500), true, [&](const db::store::pending_row& p) {
        exact.push_back(p.row->value_or("-"));
        return true;
    });
    CHECK(exact.empty());
    for (int i = 0; i < 20000 && answered < 2; ++i)
        r.loop.poll_completions(1);
    REQUIRE(answered == 2);
    calls = 0;
    s->pending(t, {}, false, [&](const db::store::pending_row&) {
        ++calls;
        return true;
    });
    CHECK(calls == 0);
    REQUIRE(s->newest_ts(t, key(7), ts, nullptr) == db::step::row);
    CHECK(ts == big_ts);
    CHECK(scan(*s, s->latest(), t).size() == 2000);
}

namespace
{

// A commit of `n` rows of 100 bytes over tree `t`, in key order as a transaction builds it.
db::commit rows_commit(db::tree_id t, int n, char fill)
{
    db::commit c;
    c.in_order = true;
    c.changes.reserve(static_cast<size_t>(n));
    for (int i = 0; i < n; ++i)
        c.changes.push_back({t, key(i), std::string(100, fill)});
    return c;
}

}   // namespace

// pgbench -i -s 100 held the leader's loop ~1.5 s while it encoded and proposed its one bundle of ten million rows
// (W14, 2026-12-07): a large commit goes into the log a piece at a time over several turns, and another node reads
// its pieces as they commit, applying it after the last.
TEST_CASE("a large commit goes into the log in pieces over several turns, and another node applies it from them")
{
    struct rig : io_handler
    {
        event_loop loop{64};
        std::unique_ptr<socketley::file_io> io;
        void on_cqe(struct io_uring_cqe* cqe) override
        {
            auto* req = static_cast<io_request*>(io_uring_cqe_get_data(cqe));
            if (req && socketley::file_io::owns_type(req->type))
                io->on_cqe(cqe);
        }
    } r;
    REQUIRE(r.loop.init());
    r.io = std::make_unique<socketley::file_io>(r.loop, &r);
    tmpdir da, db_;
    fake_log la, lb;
    auto a = std::make_unique<db::disk_store>();
    db::disk_store::options o;
    o.dir = da.path;
    o.cache_bytes = 64u << 20;
    o.checkpoint_bytes = 1ull << 40;
    o.replicated = &la;
    std::string why;
    REQUIRE_MESSAGE(a->open(o, r.io.get(), why), why);
    auto b = open_replicated(db_.path, lb);
    const db::tree_id t = a->new_tree();
    REQUIRE(b->new_tree() == t);
    int answered = 0;
    const auto put = [&](db::commit c) {
        std::vector<db::commit> v;
        v.push_back(std::move(c));
        a->commit(std::move(v), [&answered](bool ok, std::vector<uint64_t>) { answered += ok ? 1 : 100; });
    };
    const auto poll_until = [&](const std::function<bool()>& done) {
        for (int i = 0; i < 200000 && !done(); ++i)
            r.loop.poll_completions(1);
        return done();
    };
    // The tree, made by a small commit both nodes have.
    db::commit made;
    made.created = {t};
    put(std::move(made));
    REQUIRE(la.entries.size() == 1);
    CHECK(la.entries[0].kind == 'B');
    a->committed(la.entries[0].index, 1, 'B', la.entries[0].bytes);
    b->committed(1, 1, 'B', la.entries[0].bytes);
    REQUIRE(poll_until([&] { return answered == 1; }));

    // Half a million rows: about 60 pieces, more than one turn's slice encodes.
    constexpr int n = 500000;
    put(rows_commit(t, n, 'a'));
    // The turn's budget is wall time: a build under a sanitizer beside a parallel suite may end it before the first.
    const size_t first_turn = la.entries.size() - 1;
    MESSAGE("pieces in the commit's own turn: " << first_turn);
    REQUIRE(poll_until([&] { return la.entries.back().kind == 'L'; }));
    const size_t pieces = la.entries.size() - 1;
    CHECK(first_turn < pieces);
    CHECK(pieces > 50);
    CHECK(la.entries[1].kind == 'F');
    for (size_t k = 2; k < pieces; ++k)
        CHECK(la.entries[k].kind == 'P');
    for (size_t k = 1; k < pieces; ++k)
        CHECK(la.entries[k].bytes.size() == db::replicated_log::piece_bytes);
    // Not answered before the log commits its last piece.
    for (size_t k = 1; k < pieces; ++k)
        a->committed(la.entries[k].index, 1, la.entries[k].kind, la.entries[k].bytes);
    for (int i = 0; i < 100; ++i)
        r.loop.poll_completions(0);
    CHECK(answered == 1);
    a->committed(la.entries.back().index, 1, 'L', la.entries.back().bytes);
    REQUIRE(poll_until([&] { return answered == 2; }));
    CHECK(scan(*a, a->latest(), t).size() == n);

    // The other node, with an entry holding no bundle (a membership change) of the same term after each piece.
    uint64_t index = 2;
    for (size_t k = 1; k <= pieces; ++k)
    {
        CHECK(scan(*b, b->latest(), t).empty());
        b->committed(index++, 1, la.entries[k].kind, la.entries[k].bytes);
        b->committed(index++, 1, '\0', {});
    }
    const auto rows = scan(*b, b->latest(), t);
    CHECK(rows.size() == n);
    CHECK(rows.at(key(0)) == std::string(100, 'a'));
    CHECK(rows.at(key(n - 1)) == std::string(100, 'a'));
}

// pgbench -i -s 100 on three nodes swapped the 20 GB desktop (2026-12-07): the leader read a transaction's spilled
// runs back into memory to put their rows into the log, 0.85 GB per million rows.  Their cells go into the log from
// the pages, and each other node builds the same trees on its own pages, so neither holds the commit in memory.
TEST_CASE("a commit's delta trees go into the log as their cells before its bundle, and another node builds them")
{
    struct rig : io_handler
    {
        event_loop loop{64};
        std::unique_ptr<socketley::file_io> io;
        void on_cqe(struct io_uring_cqe* cqe) override
        {
            auto* req = static_cast<io_request*>(io_uring_cqe_get_data(cqe));
            if (req && socketley::file_io::owns_type(req->type))
                io->on_cqe(cqe);
        }
    } r;
    REQUIRE(r.loop.init());
    r.io = std::make_unique<socketley::file_io>(r.loop, &r);
    tmpdir da, db_, dc;
    fake_log la, lb, lc;
    auto a = std::make_unique<db::disk_store>();
    db::disk_store::options o;
    o.dir = da.path;
    o.cache_bytes = 16u << 20;
    o.checkpoint_bytes = 1ull << 40;
    o.replicated = &la;
    std::string why;
    REQUIRE_MESSAGE(a->open(o, r.io.get(), why), why);
    REQUIRE(a->streams_runs());
    auto b = open_replicated(db_.path, lb);
    auto c = open_replicated(dc.path, lc);
    const db::tree_id t = a->new_tree();
    REQUIRE(b->new_tree() == t);
    REQUIRE(c->new_tree() == t);
    int answered = 0;
    const auto put = [&](db::commit cm) {
        std::vector<db::commit> v;
        v.push_back(std::move(cm));
        a->commit(std::move(v), [&answered](bool ok, std::vector<uint64_t>) { answered += ok ? 1 : 100; });
    };
    const auto poll_until = [&](const std::function<bool()>& done) {
        for (int i = 0; i < 400000 && !done(); ++i)
            r.loop.poll_completions(1);
        return done();
    };
    const auto deliver = [&](db::disk_store& s, size_t from, size_t to) {
        for (size_t k = from; k < to; ++k)
            s.committed(la.entries[k].index, 1, la.entries[k].kind, la.entries[k].bytes);
    };
    // The tree with ten rows, which the run below deletes one of and replaces one of.
    db::commit made;
    made.created = {t};
    for (int i = 0; i < 10; ++i)
        made.changes.push_back({t, key(i), std::string("old")});
    put(std::move(made));
    deliver(*a, 0, 1);
    deliver(*b, 0, 1);
    deliver(*c, 0, 1);
    REQUIRE(poll_until([&] { return answered == 1; }));

    // A run of 30000 rows of 200 bytes (about 6 MB: several 'R' entries), as a transaction spills one.
    constexpr int n = 30000;
    auto run = a->spill_run();
    REQUIRE(run);
    std::string cell;
    for (int i = 0; i < n; ++i)
    {
        cell.assign(1, i == 3 ? db::spill_deleted : db::spill_row);
        if (i != 3)
            cell += std::string(200, static_cast<char>('a' + i % 26));
        run->add(key(i), &cell);
    }
    run->seal([](std::string w, std::optional<db::bulk_load::duplicate>) { REQUIRE(w.empty()); });
    bool written = false;
    run->when_written([&](bool ok) { written = ok; });
    REQUIRE(poll_until([&] { return written; }));
    db::commit big;
    big.deltas.push_back(db::loaded_tree{t, run->root(), run->pages(), run->id()});
    // A change in memory is newer than the run's cell of its key.
    big.changes.push_back({t, key(5), std::string("newest")});
    const size_t before = la.entries.size();
    put(std::move(big));
    // The entry before is a bundle too: waited for past it, since the staging may begin a turn later.
    REQUIRE(poll_until([&] { return la.entries.size() > before && (la.entries.back().kind == 'B' || la.entries.back().kind == 'L'); }));
    size_t rs = 0;
    for (size_t k = before; k < la.entries.size() && la.entries[k].kind == 'R'; ++k)
    {
        ++rs;
        CHECK(la.entries[k].bytes.size() <= db::replicated_log::piece_bytes + 16);
    }
    CHECK(rs >= 5);
    CHECK(la.entries.size() == before + rs + 1);
    CHECK(la.entries.back().kind == 'B');
    // No pages of the leader's: the bundle is small.
    CHECK(la.entries.back().bytes.size() < 4096);
    deliver(*a, before, la.entries.size());
    REQUIRE(poll_until([&] { return answered == 2; }));
    run->keep();
    const auto expect = [&](const std::map<std::string, std::string>& rows) {
        CHECK(rows.size() == n - 1);
        CHECK(rows.count(key(3)) == 0);
        CHECK(rows.at(key(5)) == "newest");
        CHECK(rows.at(key(0)) == std::string(200, 'a'));
        CHECK(rows.at(key(n - 1)) == std::string(200, static_cast<char>('a' + (n - 1) % 26)));
    };
    expect(scan(*a, a->latest(), t));

    // Another node: nothing until the bundle, then the same rows from trees on its own pages.
    uint64_t index = 2;
    for (size_t k = before; k < la.entries.size(); ++k)
    {
        CHECK(scan(*b, b->latest(), t).size() == 10);
        if (k + 1 == la.entries.size())
            CHECK(b->load_pages_open() > 0);
        b->committed(index++, 1, la.entries[k].kind, la.entries[k].bytes);
        b->committed(index++, 1, '\0', {});
    }
    expect(scan(*b, b->latest(), t));
    CHECK(b->load_pages_open() == 0);

    // A third node whose stream's bundle never came (its leader gave it up): the next bundle, naming no trees,
    // passes over it and gives its pages back.
    deliver(*c, before, la.entries.size() - 1);
    CHECK(c->load_pages_open() > 0);
    db::commit small;
    small.changes.push_back({t, key(7), std::string("later")});
    put(std::move(small));
    REQUIRE(la.entries.back().kind == 'B');
    c->committed(la.entries.back().index, 1, 'B', la.entries.back().bytes);
    const auto rows = scan(*c, c->latest(), t);
    CHECK(rows.size() == 10);
    CHECK(rows.at(key(7)) == "later");
    CHECK(rows.at(key(3)) == "old");
    CHECK(c->load_pages_open() == 0);
}

TEST_CASE("a bundle's pieces wait for the log's window, and pieces their leader gave up are passed over")
{
    tmpdir da, db_;
    fake_log la, lb;
    auto a = open_replicated(da.path, la);
    auto b = open_replicated(db_.path, lb);
    const db::tree_id t = a->new_tree();
    const db::tree_id u = a->new_tree();
    REQUIRE(b->new_tree() == t);
    REQUIRE(b->new_tree() == u);
    // No room: nothing is proposed until the window opens, which tick() looks at again.
    la.room_left = 0;
    db::commit x = rows_commit(t, 30000, 'x');
    x.created = {t};
    std::vector<db::commit> v;
    v.push_back(std::move(x));
    a->commit(std::move(v), [](bool, std::vector<uint64_t>) {});
    CHECK(la.entries.empty());
    // A small commit behind it waits behind it, and goes into the log after it.
    db::commit y;
    y.created = {u};
    y.changes.push_back({u, key(1), std::string("y")});
    v.clear();
    v.push_back(std::move(y));
    a->commit(std::move(v), [](bool, std::vector<uint64_t>) {});
    CHECK(la.entries.empty());
    la.room_left = SIZE_MAX;
    a->tick();
    REQUIRE(la.entries.size() >= 3);
    CHECK(la.entries.front().kind == 'F');
    CHECK(la.entries[la.entries.size() - 2].kind == 'L');
    CHECK(la.entries.back().kind == 'B');

    // The other node: the first pieces of x, then y in the same term as if x's leader gave x up, then x's last
    // piece: x is passed over, y applied.
    b->committed(1, 1, la.entries[0].kind, la.entries[0].bytes);
    b->committed(2, 1, la.entries[1].kind, la.entries[1].bytes);
    b->committed(3, 1, 'B', la.entries.back().bytes);
    b->committed(4, 1, 'L', la.entries[la.entries.size() - 2].bytes);
    const auto rows = scan(*b, b->latest(), u);
    CHECK(rows.size() == 1);
    db::row_view r;
    CHECK(b->get(b->latest(), t, key(1), r, nullptr) != db::step::row);

    // Pieces of an earlier term are given up by any entry of a later one.
    tmpdir dc;
    fake_log lc;
    auto c = open_replicated(dc.path, lc);
    REQUIRE(c->new_tree() == t);
    REQUIRE(c->new_tree() == u);
    c->committed(1, 1, la.entries[0].kind, la.entries[0].bytes);
    c->committed(2, 1, la.entries[1].kind, la.entries[1].bytes);
    c->committed(3, 2, '\0', {});
    c->committed(4, 2, 'B', la.entries.back().bytes);
    CHECK(scan(*c, c->latest(), u).size() == 1);
    CHECK(c->get(c->latest(), t, key(1), r, nullptr) != db::step::row);
}

TEST_CASE("a proposal whose index the log holds with another leader's entry is refused 40001 and that entry applied")
{
    tmpdir da, db_;
    fake_log la, lb;
    auto a = open_replicated(da.path, la);
    auto b = open_replicated(db_.path, lb);
    const db::tree_id ta = a->new_tree();
    const db::tree_id tb = b->new_tree();
    REQUIRE(ta == tb);
    std::string state, message;
    auto one = [&](db::disk_store& s, const char* v, int& answered) {
        db::commit c;
        c.created = {ta};
        c.changes.push_back({ta, key(1), std::string(v)});
        std::vector<db::commit> cs;
        cs.push_back(std::move(c));
        s.commit(std::move(cs), [&answered, &s, &state, &message](bool ok, std::vector<uint64_t>) {
            answered = ok ? 1 : -1;
            if (!ok)
                s.commit_refusal(state, message);
        });
    };
    int got_a = 0, got_b = 0;
    one(*a, "mine", got_a);
    one(*b, "theirs", got_b);
    REQUIRE(la.bundles.size() == 1);
    REQUIRE(lb.bundles.size() == 1);
    CHECK(got_a == 0);   // not answered before the log commits it

    // The log commits another leader's entry, of a later term, at the index a's proposal had.
    a->committed(1, 2, lb.bundles[0]);
    CHECK(got_a == -1);
    CHECK(state == "40001");
    db::row_view r;
    REQUIRE(a->get(a->latest(), ta, key(1), r, nullptr) == db::step::row);
    CHECK(r.bytes == "theirs");

    // The same index and term as proposed: the proposal itself, answered.
    b->committed(1, 1, lb.bundles[0]);
    CHECK(got_b == 1);
}

TEST_CASE("the owner's scans of the shards' slots read only the slots taken, and see a shard that starts reading later")
{
    db::shared_pages sh;
    std::string why;
    REQUIRE(sh.create(16, why));
    sh.be_shard(0);
    CHECK(sh.slots_used() == 1);
    sh.publish(db::root{}, 1, 0, 0);
    CHECK(sh.oldest_pin() == 0);
    const uint64_t tag = sh.retire();
    CHECK(sh.quiet_since(tag));
    {
        // A reader of a high shard, the first to take a slot past the owner's.
        db::shared_reader far(sh, ::open("/dev/null", O_RDONLY | O_CLOEXEC), 5);
        CHECK(sh.slots_used() == 6);
        db::shared_pages::published v;
        REQUIRE(far.take(v));
        CHECK(sh.oldest_pin() == 1);
        // Its epoch is the one after the retire: the frame retired before it is free, one retired after it is not.
        CHECK(sh.quiet_since(tag));
        const uint64_t later = sh.retire();
        CHECK_FALSE(sh.quiet_since(later));
        // A lower shard after it leaves the scans where they are.
        db::shared_reader near(sh, ::open("/dev/null", O_RDONLY | O_CLOEXEC), 2);
        CHECK(sh.slots_used() == 6);
        far.give_back(1);
        CHECK(sh.oldest_pin() == 0);
        CHECK(sh.quiet_since(later));
    }
    // An owner restarted on the region keeps the count its readers raised.
    sh.be_shard(0);
    CHECK(sh.slots_used() == 6);
}

TEST_CASE("a mirror takes an older version at another shard's word and keeps its frames from its oldest pin's epoch")
{
    db::shared_pages sh;
    std::string why;
    REQUIRE(sh.create(16, why));
    sh.publish(db::root{}, 1, 0, 0);
    db::shared_reader caller(sh, ::open("/dev/null", O_RDONLY | O_CLOEXEC), 1);
    db::shared_reader part(sh, ::open("/dev/null", O_RDONLY | O_CLOEXEC), 2);
    db::shared_pages::published v1;
    REQUIRE(caller.take(v1));
    CHECK(v1.version == 1);
    sh.publish(db::root{}, 2, 0, 0);
    db::shared_pages::published v2;
    REQUIRE(part.take(v2));
    CHECK(v2.version == 2);
    // A frame retired after the part's first take: its reads of version 2 may still be in it.
    const uint64_t tag = sh.retire();
    REQUIRE(part.take_at(v1));
    caller.give_back(1);
    CHECK(sh.oldest_pin() == 1);
    CHECK_FALSE(sh.quiet_since(tag));
    part.give_back(1);
    CHECK(sh.oldest_pin() == 2);
    CHECK_FALSE(sh.quiet_since(tag));
    part.give_back(2);
    CHECK(sh.oldest_pin() == 0);
    CHECK(sh.quiet_since(tag));
    CHECK_FALSE(part.take_at(db::shared_pages::published{}));
}
