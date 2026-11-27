#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"
// fs_write (share_P76 8.2.4) on a real store: the drives' staging of a file -- written anywhere, past its end, cut,
// zeroed by a hole -- and its commit, which makes the object with the bytes as written, the file's id and generation
// kept, and goes beside a file another client put meanwhile as a conflict copy. And file_io::fallocate itself, which
// the hole is punched with.
#include <algorithm>
#include <cstring>
#include <string>
#include <vector>

#include <fcntl.h>
#include <linux/falloc.h>
#include <sys/stat.h>
#include <unistd.h>

#include "shared/loop/file_io.h"
#include "storage_drive_rig.h"

using namespace socketley;
using namespace socketley::storage;
using socketley::storage::test::drive_rig;

namespace
{

fs::fs_err truncated(drive_rig& r, fs::staging& st, uint64_t size)
{
    fs::fs_err got = fs::fs_err::io;
    bool fired = false;
    st.truncate(size, [&](fs::fs_err e) { got = e; fired = true; });
    REQUIRE(r.until([&] { return fired; }));
    return got;
}

fs::fs_err zeroed(drive_rig& r, fs::staging& st, uint64_t off, uint64_t len)
{
    fs::fs_err got = fs::fs_err::io;
    bool fired = false;
    st.zero(off, len, [&](fs::fs_err e) { got = e; fired = true; });
    REQUIRE(r.until([&] { return fired; }));
    return got;
}

std::string staged(drive_rig& r, fs::staging& st, uint64_t off, uint32_t len)
{
    std::string out;
    bool fired = false;
    st.read(off, len, [&](fs::fs_err e, std::string got) { if (e == fs::fs_err::ok) out = std::move(got); fired = true; });
    REQUIRE(r.until([&] { return fired; }));
    return out;
}

}   // namespace

TEST_CASE("a new file's commit makes the object with its bytes, an id of its own and a generation")
{
    drive_rig r;
    auto st = r.stage("n.txt", false);
    REQUIRE(r.write(*st, 0, "hello") == fs::fs_err::ok);
    REQUIRE(r.write(*st, 5, ", world") == fs::fs_err::ok);
    CHECK(st->size() == 12);
    REQUIRE(r.commit(*st) == fs::fs_err::ok);
    CHECK(r.read("n.txt") == "hello, world");
    const fs::node n = r.stat("n.txt");
    CHECK(n.size == 12);
    CHECK(n.file_id != 0);
    CHECK(n.file_id != default_file_id(r.s.bucket, "n.txt"));
    CHECK(n.generation != fs::any_generation);
    // Its next commit is the same file.
    REQUIRE(r.write(*st, 0, "HELLO") == fs::fs_err::ok);
    REQUIRE(r.commit(*st) == fs::fs_err::ok);
    CHECK(r.read("n.txt") == "HELLO, world");
    CHECK(r.stat("n.txt").file_id == n.file_id);
    CHECK(r.stat("n.txt").generation == n.generation);
}

TEST_CASE("a write past the end leaves zeros before it, a truncation cuts the file, and both are committed")
{
    drive_rig r;
    REQUIRE(r.put("g.txt", "abc") == st::ok);
    auto st = r.stage("g.txt", true);
    CHECK(staged(r, *st, 0, 10) == "abc");
    REQUIRE(r.write(*st, 6, "xyz") == fs::fs_err::ok);
    CHECK(staged(r, *st, 0, 20) == std::string("abc\0\0\0xyz", 9));
    REQUIRE(truncated(r, *st, 4) == fs::fs_err::ok);
    CHECK(st->size() == 4);
    REQUIRE(r.commit(*st) == fs::fs_err::ok);
    CHECK(r.read("g.txt") == std::string("abc\0", 4));
    // Grown again by a truncation: zeros.
    REQUIRE(truncated(r, *st, 8) == fs::fs_err::ok);
    REQUIRE(r.commit(*st) == fs::fs_err::ok);
    CHECK(r.read("g.txt") == std::string("abc\0\0\0\0\0", 8));
}

TEST_CASE("a hole punched in a staged file reads as zeros, and the commit keeps them")
{
    drive_rig r;
    const std::string body(64 * 1024, 'q');
    auto st = r.stage("h.bin", false);
    REQUIRE(r.write(*st, 0, body) == fs::fs_err::ok);
    REQUIRE(zeroed(r, *st, 8192, 16384) == fs::fs_err::ok);
    std::string want = body;
    std::fill(want.begin() + 8192, want.begin() + 8192 + 16384, '\0');
    CHECK(staged(r, *st, 0, static_cast<uint32_t>(body.size())) == want);
    REQUIRE(r.commit(*st) == fs::fs_err::ok);
    CHECK(r.read("h.bin") == want);
}

TEST_CASE("a commit over a file another client put meanwhile goes beside it as a conflict copy")
{
    drive_rig r;
    REQUIRE(r.put("c.txt", "base") == st::ok);
    auto st = r.stage("c.txt", true);
    REQUIRE(r.write(*st, 0, "mine") == fs::fs_err::ok);
    // S3 puts the key while the drive has it open.
    REQUIRE(r.put("c.txt", "theirs") == st::ok);
    REQUIRE(r.commit(*st) == fs::fs_err::ok);
    const auto ks = r.keys();
    REQUIRE(ks.size() == 2);
    CHECK(r.read("c.txt") == "theirs");
    const auto copy = std::find_if(ks.begin(), ks.end(), [](const std::string& k) { return k != "c.txt"; });
    REQUIRE(copy != ks.end());
    CHECK(copy->find("conflict") != std::string::npos);
    CHECK(r.read(*copy) == "mine");
}

TEST_CASE("an open that empties a file (O_TRUNC) keeps the file it empties: its id and generation")
{
    drive_rig r;
    REQUIRE(r.put("t.txt", "a longer body than the next") == st::ok);
    const fs::node before = r.stat("t.txt");
    auto st = r.stage("t.txt", false);
    CHECK(st->size() == 0);
    REQUIRE(r.write(*st, 0, "short") == fs::fs_err::ok);
    REQUIRE(r.commit(*st) == fs::fs_err::ok);
    CHECK(r.read("t.txt") == "short");
    const fs::node after = r.stat("t.txt");
    CHECK(after.file_id == before.file_id);
    CHECK(after.generation == before.generation);
}

namespace
{
struct io_rig : io_handler
{
    event_loop               loop{64};
    std::unique_ptr<file_io> io;
    io_rig()
    {
        REQUIRE(loop.init());
        io = std::make_unique<file_io>(loop, this);
    }
    void on_cqe(struct io_uring_cqe* cqe) override
    {
        auto* req = static_cast<io_request*>(io_uring_cqe_get_data(cqe));
        if (req && file_io::owns_type(req->type))
            io->on_cqe(cqe);
    }
    int64_t fallocate(int fd, int mode, uint64_t off, uint64_t len)
    {
        int64_t got = 1;
        bool fired = false;
        REQUIRE(io->fallocate(fd, mode, off, len, [&](int64_t r) { got = r; fired = true; }));
        for (int i = 0; i < 10000 && !fired; ++i)
            loop.poll_completions(1);
        REQUIRE(fired);
        return got;
    }
};
}   // namespace

TEST_CASE("file_io::fallocate: room made past the end, and a hole punched that keeps the size and reads as zeros")
{
    io_rig r;
    char path[] = "/tmp/socketley-fallocate-XXXXXX";
    const int fd = ::mkstemp(path);
    REQUIRE(fd >= 0);
    ::unlink(path);
    const std::string body(1 << 20, 'z');
    REQUIRE(::pwrite(fd, body.data(), body.size(), 0) == static_cast<ssize_t>(body.size()));
    // Room for 4 MiB: the size is 4 MiB, the bytes before as they were.
    REQUIRE(r.fallocate(fd, 0, 0, 4u << 20) == 0);
    struct stat sb{};
    REQUIRE(::fstat(fd, &sb) == 0);
    CHECK(sb.st_size == (4 << 20));
    // A range past 32 bits of length is taken whole (the length is 64 bits on the ring).
    const int64_t big = r.fallocate(fd, FALLOC_FL_KEEP_SIZE, 4u << 20, (uint64_t{1} << 32) + 4096);
    CHECK((big == 0 || big == -ENOSPC || big == -EFBIG));
    REQUIRE(::fstat(fd, &sb) == 0);
    CHECK(sb.st_size == (4 << 20));
    // A hole of 256 KiB at 64 KiB: the size kept, the range zeros, the rest as written.
    const int64_t hole = r.fallocate(fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, 64 << 10, 256 << 10);
    if (hole == -EOPNOTSUPP)
    {
        ::close(fd);
        MESSAGE("the file system punches no holes");
        return;
    }
    REQUIRE(hole == 0);
    REQUIRE(::fstat(fd, &sb) == 0);
    CHECK(sb.st_size == (4 << 20));
    std::string got(1 << 20, '?');
    REQUIRE(::pread(fd, got.data(), got.size(), 0) == static_cast<ssize_t>(got.size()));
    std::string want = body;
    std::fill(want.begin() + (64 << 10), want.begin() + (320 << 10), '\0');
    CHECK(got == want);
    // A bad descriptor is the kernel's answer, not a crash.
    CHECK(r.fallocate(-1, 0, 0, 4096) == -EBADF);
    ::close(fd);
}
