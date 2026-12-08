#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include "shared/loop/event_loop.h"
#include "shared/cluster/raft.h"
#include "shared/cluster/raft_storage.h"
#include "shared/persist/page_cache.h"
#include "shared/util/crc.h"

#include <chrono>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <unistd.h>
#include <vector>

// Raft's WAL and snapshot files: what recovery keeps, what it cuts, and that the io_uring writer leaves exactly the node's state behind.

namespace raft = socketley::raft;
namespace st   = socketley::raft::storage;
namespace fs   = std::filesystem;

// A wait on the ring bounded by the clock, not by turns: a loaded machine's sync can take seconds.
struct deadline
{
    std::chrono::steady_clock::time_point end = std::chrono::steady_clock::now() + std::chrono::seconds(60);
    bool left() const { return std::chrono::steady_clock::now() < end; }
};

namespace {

raft::entry make_entry(raft::index_t i, raft::term_t t, std::string data = "")
{
    raft::entry e;
    e.index = i;
    e.term  = t;
    e.data  = data.empty() ? "e" + std::to_string(i) + "t" + std::to_string(t) : data;
    return e;
}

struct tmpdir
{
    std::string path;

    tmpdir()
    {
        char tmpl[] = "/tmp/socketley-raftwal-XXXXXX";
        path = ::mkdtemp(tmpl);
    }
    ~tmpdir()
    {
        std::error_code ec;
        fs::remove_all(path, ec);
    }
};

std::string slurp(const std::string& p)
{
    std::ifstream f(p, std::ios::binary);
    std::stringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

void spill(const std::string& p, const std::string& data)
{
    std::ofstream f(p, std::ios::binary | std::ios::trunc);
    f << data;
}

raft::persisted fresh(std::vector<raft::node_id> voters)
{
    raft::persisted p;
    p.snap.voters = std::move(voters);
    p.snap.data   = "book";
    return p;
}

std::vector<std::string> names_in(const std::string& dir)
{
    std::vector<std::string> out;
    for (const auto& e : fs::directory_iterator(dir))
        out.push_back(e.path().filename().string());
    std::sort(out.begin(), out.end());
    return out;
}

}   // namespace

TEST_CASE("crc32c is the Castagnoli polynomial")
{
    CHECK(socketley::crc::crc32c("123456789", 9) == 0xE3069283u);
    CHECK(socketley::crc::crc32c("", 0) == 0u);
}

TEST_CASE("crc32c agrees with a bitwise reference at every length, offset and seed")
{
    // Every path ends in single bytes, so the tails and odd starts are what a single vector does not reach; and the fold
    // takes over at a length, on both sides of which it must agree.
    auto reference = [](const unsigned char* p, size_t n, uint32_t crc) {
        crc = ~crc;
        while (n--)
        {
            crc ^= *p++;
            for (int k = 0; k < 8; ++k)
                crc = (crc & 1) ? (crc >> 1) ^ 0x82F63B78u : crc >> 1;
        }
        return ~crc;
    };
    std::vector<unsigned char> buf(4096 + 16);
    uint64_t x = 0x9E3779B97F4A7C15ull;
    for (auto& b : buf)
    {
        x ^= x << 13; x ^= x >> 7; x ^= x << 17;
        b = static_cast<unsigned char>(x);
    }
    for (size_t off = 0; off < 16; ++off)
        // From 384 bytes three streams run over blocks of 4096, 512 and 128 bytes, joined by PCLMUL, one stream after.
        for (size_t n : { 0u, 1u, 7u, 8u, 9u, 15u, 16u, 17u, 63u, 64u, 65u, 127u, 128u, 129u, 255u, 256u, 257u, 271u,
                          383u, 384u, 1000u, 2047u, 2048u, 2049u, 4096u })
        {
            const uint32_t seed = static_cast<uint32_t>(off * 2654435761u + n);
            const uint32_t want = reference(buf.data() + off, n, seed);
            CHECK(socketley::crc::crc32c(buf.data() + off, n, seed) == want);
            // The table a CPU without SSE4.2 falls back to, which this one never takes on its own.
            CHECK(~socketley::crc::detail::sliced(socketley::crc::detail::castagnoli, ~seed, buf.data() + off, n) == want);
        }
}

TEST_CASE("replay applies hard state, entries and truncations, and a re-stated entry cuts nothing")
{
    std::string wal;
    st::append_hard(wal, raft::hard_state{3, 2});
    for (raft::index_t i = 1; i <= 5; ++i)
        st::append_entry(wal, make_entry(i, 1));
    st::append_truncate(wal, 4);
    st::append_entry(wal, make_entry(4, 3));
    // The same entry again, as a rotated segment's image says it, must not drop entry 5 behind it.
    st::append_entry(wal, make_entry(5, 3));
    st::append_entry(wal, make_entry(2, 1));
    st::append_hard(wal, raft::hard_state{4, 0});

    raft::persisted p;
    const st::replay_result r = st::replay(wal, p);
    CHECK(r.stopped.empty());
    CHECK(r.valid == wal.size());
    CHECK(p.hard == raft::hard_state{4, 0});
    REQUIRE(p.log.size() == 5);
    CHECK(p.log[2] == make_entry(3, 1));
    CHECK(p.log[3] == make_entry(4, 3));
    CHECK(p.log[4] == make_entry(5, 3));

    // An entry of another term at an index the log holds replaces everything from there.
    std::string conflict;
    st::append_entry(conflict, make_entry(3, 7));
    CHECK(st::replay(conflict, p).stopped.empty());
    CHECK(p.log.size() == 3);
    CHECK(p.log.back() == make_entry(3, 7));

    // A gap is where replay stops, since what should fill it was lost.
    std::string gap;
    st::append_entry(gap, make_entry(9, 7));
    const st::replay_result g = st::replay(gap, p);
    CHECK_FALSE(g.stopped.empty());
    CHECK(g.valid == 0);
    CHECK(p.log.size() == 3);
}

TEST_CASE("a torn tail at any byte is cut back to the last whole record")
{
    std::string wal;
    std::vector<size_t> ends;
    st::append_hard(wal, raft::hard_state{1, 1});
    ends.push_back(wal.size());
    for (raft::index_t i = 1; i <= 6; ++i)
    {
        st::append_entry(wal, make_entry(i, 1, std::string(i * 7, 'x')));
        ends.push_back(wal.size());
    }

    for (size_t cut = 0; cut <= wal.size(); ++cut)
    {
        raft::persisted p;
        const st::replay_result r = st::replay(std::string_view(wal).substr(0, cut), p);
        size_t whole = 0, records = 0;
        for (size_t e : ends)
            if (e <= cut)
            {
                whole = e;
                ++records;
            }
        REQUIRE(r.valid == whole);
        CHECK(r.stopped.empty() == (cut == whole));
        CHECK(p.log.size() == (records ? records - 1 : 0));
    }

    // A flipped bit anywhere in a record ends replay at that record.
    for (size_t k = 0; k < ends.size(); ++k)
    {
        std::string bad = wal;
        const size_t begin = k ? ends[k - 1] : 0;
        bad[begin + (ends[k] - begin) / 2] ^= 0x10;
        raft::persisted p;
        CHECK(st::replay(bad, p).valid == begin);
    }
}

TEST_CASE("recovery truncates a torn segment on disk and keeps every whole record")
{
    tmpdir d;
    std::string err;
    REQUIRE(st::initialize(d.path, fresh({1}), err));

    st::recovery rec;
    REQUIRE(st::recover(d.path, rec, err));
    CHECK(rec.state.snap.voters == std::vector<raft::node_id>{1});
    CHECK(rec.state.snap.data == "book");
    CHECK(rec.state.log.empty());

    std::string tail;
    st::append_hard(tail, raft::hard_state{2, 1});
    st::append_entry(tail, make_entry(1, 2));
    st::append_entry(tail, make_entry(2, 2));
    const size_t whole = tail.size();
    st::append_entry(tail, make_entry(3, 2));
    tail.resize(tail.size() - 3);
    spill(rec.segment, slurp(rec.segment) + tail);
    const size_t before = rec.segment_len;

    REQUIRE(st::recover(d.path, rec, err));
    CHECK(rec.state.hard == raft::hard_state{2, 1});
    REQUIRE(rec.state.log.size() == 2);
    CHECK(rec.state.log[1] == make_entry(2, 2));
    CHECK(rec.segment_len == before + whole);
    CHECK(fs::file_size(rec.segment) == before + whole);
    REQUIRE(rec.notes.size() == 1);
    CHECK(rec.notes[0].find("truncated") != std::string::npos);

    // Files hold the state machine, so nobody else may read them.
    struct stat sb{};
    REQUIRE(::stat(rec.segment.c_str(), &sb) == 0);
    CHECK((sb.st_mode & 0777) == 0600);
}

TEST_CASE("a damaged record with whole ones after it is refused, not cut away with what was synced")
{
    tmpdir d;
    std::string err;
    REQUIRE(st::initialize(d.path, fresh({1}), err));
    st::recovery rec;
    REQUIRE(st::recover(d.path, rec, err));

    std::string tail;
    st::append_hard(tail, raft::hard_state{7, 2});
    const size_t hard_end = tail.size();
    st::append_entry(tail, make_entry(1, 7));
    st::append_entry(tail, make_entry(2, 7));
    // A bit flipped inside the hard state, the vote of term 7 the node must not forget.
    tail[hard_end / 2] ^= 0x10;
    const std::string whole = slurp(rec.segment) + tail;
    spill(rec.segment, whole);

    st::recovery again;
    CHECK_FALSE(st::recover(d.path, again, err));
    CHECK(err.find("damaged") != std::string::npos);
    CHECK(slurp(rec.segment) == whole);
}

TEST_CASE("a torn tail whose every byte could begin a long record is cut in the time its size takes, not its square")
{
    tmpdir d;
    std::string err;
    REQUIRE(st::initialize(d.path, fresh({1}), err));
    st::recovery rec;
    REQUIRE(st::recover(d.path, rec, err));
    const std::string before = slurp(rec.segment);

    // Four mebibytes that read, at every fourth byte, as the head of a record a mebibyte long: none is one, and each
    // was summed whole to find that out, 768 GiB of it.
    std::string tail;
    for (size_t i = 0; i < (4u << 20) / 4; ++i)
        tail.append("\x00\x00\x10\x00", 4);
    spill(rec.segment, before + tail);

    const auto began = std::chrono::steady_clock::now();
    st::recovery again;
    REQUIRE_MESSAGE(st::recover(d.path, again, err), err);
    CHECK(std::chrono::steady_clock::now() - began < std::chrono::seconds(5));
    CHECK(slurp(rec.segment) == before);
}

TEST_CASE("an unfinished rotation is discarded and the segment before it decides")
{
    tmpdir d;
    std::string err;
    raft::persisted p = fresh({1, 2, 3});
    p.hard = raft::hard_state{5, 2};
    for (raft::index_t i = 1; i <= 8; ++i)
        p.log.push_back(make_entry(i, 5));
    REQUIRE(st::initialize(d.path, p, err));

    // A newer snapshot and a segment whose image never got its seal, as a crash inside the rotation leaves them.
    raft::snapshot s;
    s.index  = 6;
    s.term   = 5;
    s.voters = {1, 2, 3};
    std::string snap;
    st::append_snapshot(snap, s);
    spill(d.path + "/" + st::snapshot_name(6, 5), snap);
    std::string half;
    st::append_hard(half, raft::hard_state{5, 2});
    spill(d.path + "/" + st::segment_name(2), half);
    spill(d.path + "/whatever.tmp", "x");

    st::recovery rec;
    REQUIRE(st::recover(d.path, rec, err));
    CHECK(rec.segment_seq == 1);
    CHECK(rec.state.snap.index == 0);
    CHECK(rec.state.log.size() == 8);
    CHECK(rec.state.hard == raft::hard_state{5, 2});
    CHECK(names_in(d.path) == std::vector<std::string>{st::snapshot_name(0, 0), st::segment_name(1)});
}

TEST_CASE("a sealed segment whose snapshot is missing is refused, never guessed around")
{
    tmpdir d;
    std::string err;
    REQUIRE(st::initialize(d.path, fresh({1}), err));
    fs::remove(d.path + "/" + st::snapshot_name(0, 0));
    st::recovery rec;
    CHECK_FALSE(st::recover(d.path, rec, err));
    CHECK(err.find("missing or corrupt") != std::string::npos);
}

namespace {

// Drives one node's readies through the writer the way raft_host does, one persist at a time.
struct harness
{
    event_loop loop{256};
    st::wal    w;
    std::unique_ptr<raft::node> n;
    raft::index_t applied = 0;

    void drain()
    {
        for (deadline t; t.left() && w.busy();)
            loop.poll_completions(1);
    }

    void pump()
    {
        while (n->has_ready())
        {
            raft::ready r = n->take_ready();
            bool ok = false, called = false;
            if (w.persist(r, *n, [&](bool k) { ok = k; called = true; }))
            {
                drain();
                REQUIRE(called);
                REQUIRE(ok);
            }
            REQUIRE_FALSE(w.failed());
            for (const raft::entry& e : r.committed)
                applied = e.index;
        }
    }
};

}   // namespace

TEST_CASE("the io_uring writer leaves exactly the node's state behind, one fsync per ready")
{
    tmpdir d;
    std::string err;
    REQUIRE(st::initialize(d.path, fresh({1}), err));
    st::recovery rec;
    REQUIRE(st::recover(d.path, rec, err));

    harness h;
    REQUIRE(h.loop.init());
    REQUIRE(h.w.open(h.loop, d.path, rec, err));
    raft::options o;
    o.id = 1;
    h.n  = std::make_unique<raft::node>(o, rec.state);
    for (int i = 0; i < 40 && h.n->current_role() != raft::role::leader; ++i)
    {
        h.n->tick();
        h.pump();
    }
    REQUIRE(h.n->current_role() == raft::role::leader);

    // Ten proposals before one ready are one write and one fsync: the group commit.
    const uint64_t before = h.w.fsyncs();
    for (int i = 0; i < 10; ++i)
        REQUIRE(h.n->propose("p" + std::to_string(i)).status == raft::propose_status::ok);
    h.pump();
    CHECK(h.w.fsyncs() == before + 1);

    // A compaction rotates the segment, and the next appends go into the new one; the old one keeps the two entries
    // past the snapshot, so it stays.
    REQUIRE(h.n->compact(h.applied - 2, "sm-state"));
    h.pump();
    for (int i = 0; i < 5; ++i)
        REQUIRE(h.n->propose("q" + std::to_string(i)).status == raft::propose_status::ok);
    h.pump();
    h.drain();
    for (int i = 0; i < 50; ++i)
        h.loop.poll_completions(1);
    CHECK(names_in(d.path) == std::vector<std::string>{st::snapshot_name(h.n->current_snapshot().index,
                                                                         h.n->current_snapshot().term),
                                                         st::segment_name(1), st::segment_name(2)});
    const uint64_t rotated = fs::file_size(d.path + "/" + st::segment_name(2));

    // A second one past every entry of segment 1 deletes it, and keeps segment 2 for the entry after its snapshot.
    REQUIRE(h.n->compact(h.applied - 1, "sm-state"));
    h.pump();
    h.drain();
    for (int i = 0; i < 50; ++i)
        h.loop.poll_completions(1);
    const raft::index_t snap_index = h.n->current_snapshot().index;
    CHECK(names_in(d.path) == std::vector<std::string>{st::snapshot_name(snap_index, h.n->current_snapshot().term),
                                                         st::segment_name(2), st::segment_name(3)});
    // A rotation writes no entry the log already made durable.
    CHECK(fs::file_size(d.path + "/" + st::segment_name(3)) < 100);
    CHECK(rotated > fs::file_size(d.path + "/" + st::segment_name(3)));

    st::recovery back;
    REQUIRE(st::recover(d.path, back, err));
    CHECK(back.notes.empty());
    CHECK(back.state.hard == raft::hard_state{h.n->term(), h.n->vote()});
    CHECK(back.state.snap.index == snap_index);
    CHECK(back.state.snap.data == "sm-state");
    CHECK(back.state.snap.voters == std::vector<raft::node_id>{1});
    REQUIRE(back.state.log.size() == h.n->last_index() - snap_index);
    for (raft::index_t i = snap_index + 1; i <= h.n->last_index(); ++i)
        CHECK(back.state.log[i - snap_index - 1] == *h.n->entry_at(i));
    CHECK(back.segment_len == fs::file_size(back.segment));
    CHECK(back.segment_seq == 3);
    REQUIRE(back.older.size() == 1);
    CHECK(back.older[0].first == 2);
    CHECK(back.older[0].second == h.n->last_index());

    h.w.retire();
    h.loop.shutdown_ring();
}

TEST_CASE("a rotation's truncation undoes what an older segment kept past the snapshot, and only a prefix of segments goes")
{
    tmpdir d;
    std::string err;
    raft::persisted p = fresh({1, 2, 3});
    p.hard = raft::hard_state{5, 2};
    for (raft::index_t i = 1; i <= 8; ++i)
        p.log.push_back(make_entry(i, 5, "old" + std::to_string(i)));
    REQUIRE(st::initialize(d.path, p, err));

    // Segment 2: a snapshot at 3 from the leader, the log past it cut, and entries 4..5 of term 6 written.
    raft::snapshot s;
    s.index  = 3;
    s.term   = 5;
    s.voters = {1, 2, 3};
    std::string snap;
    st::append_snapshot(snap, s);
    spill(d.path + "/" + st::snapshot_name(3, 5), snap);
    std::string seg;
    st::append_base(seg, 3, 5);
    st::append_hard(seg, raft::hard_state{6, 1});
    st::append_truncate(seg, 4);
    st::append_entry(seg, make_entry(4, 6, "new4"));
    st::append_seal(seg);
    st::append_entry(seg, make_entry(5, 6, "new5"));
    spill(d.path + "/" + st::segment_name(2), seg);

    st::recovery rec;
    REQUIRE(st::recover(d.path, rec, err));
    REQUIRE(rec.state.log.size() == 2);
    CHECK(rec.state.log[0] == make_entry(4, 6, "new4"));
    CHECK(rec.state.log[1] == make_entry(5, 6, "new5"));
    CHECK(rec.state.hard == raft::hard_state{6, 1});
    CHECK(rec.segment_seq == 2);
    CHECK(rec.segment_max == 5);
    // Segment 1 holds entries past 3, which segment 2's truncation undoes only while segment 1 is replayed before it.
    REQUIRE(rec.older.size() == 1);
    CHECK(rec.older[0] == std::pair<uint64_t, raft::index_t>{1, 8});
    REQUIRE(rec.offsets.size() == 2);
    CHECK(rec.offsets[0].first == 2);
    CHECK(rec.offsets[1].first == 2);
    CHECK(names_in(d.path) == std::vector<std::string>{st::snapshot_name(3, 5), st::segment_name(1), st::segment_name(2)});

    // A third segment at a snapshot at 5: segment 2's entries are all held by it, but segment 1 before it is not.
    s.index = 5;
    s.term  = 6;
    snap.clear();
    st::append_snapshot(snap, s);
    spill(d.path + "/" + st::snapshot_name(5, 6), snap);
    seg.clear();
    st::append_base(seg, 5, 6);
    st::append_hard(seg, raft::hard_state{6, 1});
    st::append_seal(seg);
    st::append_entry(seg, make_entry(6, 6, "new6"));
    spill(d.path + "/" + st::segment_name(3), seg);
    st::recovery again;
    REQUIRE(st::recover(d.path, again, err));
    REQUIRE(again.state.log.size() == 1);
    CHECK(again.state.log[0] == make_entry(6, 6, "new6"));
    // Segment 1's max (8) is past the snapshot (5): it is the oldest and stays, and with it segment 2 behind it.
    CHECK(again.older.size() == 2);
    CHECK(names_in(d.path) == std::vector<std::string>{st::snapshot_name(5, 6), st::segment_name(1), st::segment_name(2),
                                                         st::segment_name(3)});

    // A fourth at a snapshot at 9 passes all three, and all three go.
    s.index = 9;
    snap.clear();
    st::append_snapshot(snap, s);
    spill(d.path + "/" + st::snapshot_name(9, 6), snap);
    seg.clear();
    st::append_base(seg, 9, 6);
    st::append_hard(seg, raft::hard_state{6, 1});
    st::append_seal(seg);
    st::append_entry(seg, make_entry(10, 6, "new10"));
    spill(d.path + "/" + st::segment_name(4), seg);
    st::recovery last;
    REQUIRE(st::recover(d.path, last, err));
    REQUIRE(last.state.log.size() == 1);
    CHECK(last.state.log[0] == make_entry(10, 6, "new10"));
    CHECK(last.older.empty());
    CHECK(names_in(d.path) == std::vector<std::string>{st::snapshot_name(9, 6), st::segment_name(4)});
}

TEST_CASE("a snapshot from the leader written by the WAL cuts what the older segment holds past it")
{
    tmpdir d;
    std::string err;
    raft::persisted p = fresh({1, 2, 3});
    p.hard = raft::hard_state{5, 2};
    for (raft::index_t i = 1; i <= 8; ++i)
        p.log.push_back(make_entry(i, 5));
    REQUIRE(st::initialize(d.path, p, err));
    st::recovery rec;
    REQUIRE(st::recover(d.path, rec, err));

    harness h;
    REQUIRE(h.loop.init());
    REQUIRE(h.w.open(h.loop, d.path, rec, err));
    raft::options o;
    o.id = 1;
    h.n  = std::make_unique<raft::node>(o, rec.state);

    // What a follower's ready holds for a leader's snapshot at 3 of another history: the snapshot, the log past it cut.
    auto s   = std::make_shared<raft::snapshot>();
    s->index  = 3;
    s->term   = 6;
    s->voters = {1, 2, 3};
    s->data   = "leader-state";
    raft::ready r;
    r.snap          = s;
    r.truncate_from = 4;
    bool ok = false;
    REQUIRE(h.w.persist(r, *h.n, [&](bool k) { ok = k; }));
    h.drain();
    REQUIRE(ok);
    std::string out;
    CHECK_FALSE(h.w.load(5, 5, out));

    st::recovery back;
    REQUIRE(st::recover(d.path, back, err));
    CHECK(back.state.snap.index == 3);
    CHECK(back.state.snap.data == "leader-state");
    CHECK(back.state.log.empty());
    h.w.retire();
    h.loop.shutdown_ring();
}

TEST_CASE("a node that persists its commit index applies what it knew committed when it starts again alone")
{
    for (bool on : {false, true})
    {
        tmpdir d;
        std::string err;
        REQUIRE(st::initialize(d.path, fresh({1}), err));
        st::recovery rec;
        REQUIRE(st::recover(d.path, rec, err));

        harness h;
        REQUIRE(h.loop.init());
        REQUIRE(h.w.open(h.loop, d.path, rec, err));
        raft::options o;
        o.id = 1;
        o.persist_commit = on;
        h.n  = std::make_unique<raft::node>(o, rec.state);
        for (int i = 0; i < 40 && h.n->current_role() != raft::role::leader; ++i)
        {
            h.n->tick();
            h.pump();
        }
        REQUIRE(h.n->current_role() == raft::role::leader);
        for (int i = 0; i < 10; ++i)
            REQUIRE(h.n->propose("p" + std::to_string(i)).status == raft::propose_status::ok);
        h.pump();
        const uint64_t before = h.w.fsyncs();
        // The commit index rides on the next batch of entries, never on a sync of its own.
        REQUIRE(h.n->propose("q").status == raft::propose_status::ok);
        h.pump();
        CHECK(h.w.fsyncs() == before + 1);
        const raft::index_t first = h.n->commit_index();
        CHECK(first == h.n->last_index());
        h.drain();
        h.w.retire();
        h.loop.shutdown_ring();

        st::recovery back;
        REQUIRE(st::recover(d.path, back, err));
        CHECK(back.notes.empty());
        CHECK(back.state.commit == (on ? first : 0));
        raft::node again(o, back.state);
        CHECK(again.commit_index() == (on ? first : back.state.snap.index));
        if (on)
        {
            REQUIRE(again.has_ready());
            raft::ready r = again.take_ready();
            REQUIRE_FALSE(r.committed.empty());
            CHECK(r.committed.back().index == first);
        }
    }
}

TEST_CASE("a follower stopped while its append is on the ring keeps the commit it learned meanwhile")
{
    tmpdir d;
    std::string err;
    REQUIRE(st::initialize(d.path, fresh({1, 2, 3}), err));
    st::recovery rec;
    REQUIRE(st::recover(d.path, rec, err));

    harness h;
    REQUIRE(h.loop.init());
    REQUIRE(h.w.open(h.loop, d.path, rec, err));
    raft::options o;
    o.id = 2;
    o.persist_commit = true;
    h.n  = std::make_unique<raft::node>(o, rec.state);

    raft::message app;
    app.type    = raft::msg_type::append;
    app.from    = 1;
    app.to      = 2;
    app.term    = 1;
    app.entries = {raft::entry{1, 1, raft::entry_type::normal, "a"}, raft::entry{1, 2, raft::entry_type::normal, "b"}};
    h.n->step(app);
    REQUIRE(h.n->has_ready());
    raft::ready r = h.n->take_ready();
    bool called = false;
    REQUIRE(h.w.persist(r, *h.n, [&](bool) { called = true; }));
    REQUIRE(h.w.busy());

    // The leader's next message says both committed while the append is still being written.
    raft::message hb;
    hb.type   = raft::msg_type::heartbeat;
    hb.from   = 1;
    hb.to     = 2;
    hb.term   = 1;
    hb.commit = 2;
    h.n->step(hb);
    REQUIRE(h.n->commit_index() == 2);

    // The group's stop: no tick comes after it, and the append lands on its own.
    h.w.note_commit(*h.n, true);
    h.drain();
    CHECK(called);
    h.w.retire();
    h.loop.shutdown_ring();

    st::recovery back;
    REQUIRE(st::recover(d.path, back, err));
    CHECK(back.notes.empty());
    REQUIRE(back.state.log.size() == 2);
    CHECK(back.state.commit == 2);
}

TEST_CASE("a ring with no room at the moment defers a ready rather than ending the WAL, and the same ready lands after")
{
    // A full submission queue is a moment's (completions not yet reaped under load), and a WAL that took it for a
    // failure stopped its raft for good: the daemon's raft_host fail_stop()s on it.
    tmpdir d;
    std::string err;
    REQUIRE(st::initialize(d.path, fresh({1}), err));
    st::recovery rec;
    REQUIRE(st::recover(d.path, rec, err));

    harness h;
    REQUIRE(h.loop.init());
    REQUIRE(h.w.open(h.loop, d.path, rec, err));
    raft::options o;
    o.id = 1;
    h.n  = std::make_unique<raft::node>(o, rec.state);
    for (int i = 0; i < 40 && h.n->current_role() != raft::role::leader; ++i)
    {
        h.n->tick();
        h.pump();
    }
    REQUIRE(h.n->current_role() == raft::role::leader);
    for (int i = 0; i < 6; ++i)
        REQUIRE(h.n->propose("p" + std::to_string(i)).status == raft::propose_status::ok);
    h.pump();

    // Both of persist's paths: an append, then a compaction's rotation into a new segment.
    for (int round = 0; round < 2; ++round)
    {
        CAPTURE(round);
        if (round == 0)
            for (int i = 0; i < 3; ++i)
                REQUIRE(h.n->propose("q" + std::to_string(i)).status == raft::propose_status::ok);
        else
            REQUIRE(h.n->compact(h.applied - 1, "sm-state"));
        REQUIRE(h.n->has_ready());
        raft::ready r = h.n->take_ready();
        h.w.room_for_test = [](unsigned) { return false; };
        bool called = false;
        CHECK_FALSE(h.w.persist(r, *h.n, [&](bool) { called = true; }));
        CHECK_FALSE(h.w.failed());
        CHECK_FALSE(called);
        CHECK_FALSE(h.w.busy());
        // Nothing of the rotation left behind: no temporary, no next segment begun.
        for (const std::string& f : names_in(d.path))
            CHECK(f.find(".tmp") == std::string::npos);
        h.w.room_for_test = nullptr;
        bool ok = false;
        REQUIRE(h.w.persist(r, *h.n, [&](bool k) {
            ok     = k;
            called = true;
        }));
        h.drain();
        CHECK(called);
        CHECK(ok);
        for (const raft::entry& e : r.committed)
            h.applied = e.index;
        h.pump();
    }
    h.drain();
    for (int i = 0; i < 50; ++i)
        h.loop.poll_completions(1);

    st::recovery back;
    REQUIRE(st::recover(d.path, back, err));
    const raft::index_t snap_index = h.n->current_snapshot().index;
    CHECK(back.state.snap.index == snap_index);
    CHECK(back.state.snap.data == "sm-state");
    REQUIRE(back.state.log.size() == h.n->last_index() - snap_index);
    for (raft::index_t i = snap_index + 1; i <= h.n->last_index(); ++i)
        CHECK(back.state.log[i - snap_index - 1] == *h.n->entry_at(i));

    h.w.retire();
    h.loop.shutdown_ring();
}

TEST_CASE("the page cache's flags for a write-only file, as the WAL opens its segments, are ones its filesystem takes")
{
    // RWF_DONTCACHE is asked with a one-byte read. On a write-only descriptor that read fails with EBADF whatever the
    // filesystem, and taken for "it takes it", every WAL write on a filesystem without it (tmpfs) failed EOPNOTSUPP.
    tmpdir d;
    const std::string path = d.path + "/probe";
    const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    REQUIRE(fd >= 0);
    const int flags = socketley::page_cache::write_flags(fd);
    char b = 'x';
    iovec v{&b, 1};
    const ssize_t n = ::pwritev2(fd, &v, 1, 0, flags);
    INFO("flags " << flags << ": " << (n < 0 ? std::strerror(errno) : "written"));
    CHECK(n == 1);
    ::close(fd);
}

TEST_CASE("a WAL opened on a directory while the last one's rotation is still on the ring: neither takes the other's temporary")
{
    // A raft group stopped with a compaction's chain submitted and its directory opened again at once (its successor in
    // the same process): the old chain -- the snapshot's temporary written, synced and renamed in -- still runs in the
    // kernel. Both chains named the temporary <snapshot>.tmp, so the old one's rename took the new one's file and the
    // new WAL failed ("rename failed: No such file or directory"; test_raft_group on ext4, 3 runs in 5). Here the two
    // chains are submitted before either runs, so it is so on every filesystem.
    tmpdir d;
    std::string err;
    REQUIRE(st::initialize(d.path, fresh({1}), err));
    st::recovery rec;
    REQUIRE(st::recover(d.path, rec, err));

    harness h;
    REQUIRE(h.loop.init());
    REQUIRE(h.w.open(h.loop, d.path, rec, err));
    raft::options o;
    o.id = 1;
    h.n = std::make_unique<raft::node>(o, rec.state);
    for (int i = 0; i < 40 && h.n->current_role() != raft::role::leader; ++i)
    {
        h.n->tick();
        h.pump();
    }
    REQUIRE(h.n->current_role() == raft::role::leader);
    for (int i = 0; i < 6; ++i)
        REQUIRE(h.n->propose("p" + std::to_string(i)).status == raft::propose_status::ok);
    h.pump();
    const raft::index_t at = h.applied - 1;

    // The first WAL's rotation submitted, its completions not reaped; the WAL let go of as raft_group::stop does.
    REQUIRE(h.n->compact(at, "sm-state"));
    raft::ready r1 = h.n->take_ready();
    REQUIRE(h.w.persist(r1, *h.n, [](bool) {}));
    h.w.retire();

    // The directory opened again by a second WAL, which writes the same compaction (the same snapshot's name).
    st::recovery rec2;
    REQUIRE(st::recover(d.path, rec2, err));
    st::wal w2;
    REQUIRE(w2.open(h.loop, d.path, rec2, err));
    bool called = false, ok = false;
    REQUIRE(w2.persist(r1, *h.n, [&](bool k) {
        ok = k;
        called = true;
    }));
    for (deadline t; t.left() && w2.busy();)
        h.loop.poll_completions(1);
    INFO(w2.error());
    CHECK(called);
    CHECK(ok);
    CHECK_FALSE(w2.failed());
    for (int i = 0; i < 50; ++i)
        h.loop.poll_completions(1);

    // What is on the disk is the compaction, written whole by the second WAL, and no temporary left of either.
    st::recovery back;
    REQUIRE(st::recover(d.path, back, err));
    CHECK(back.state.snap.index == at);
    CHECK(back.state.snap.data == "sm-state");
    for (const std::string& f : names_in(d.path))
        CHECK(f.find(".tmp") == std::string::npos);

    w2.retire();
    h.loop.shutdown_ring();
}

TEST_CASE("an entry let go of once applied is read back from the WAL, from the older segment after a rotation too")
{
    tmpdir d;
    std::string err;
    REQUIRE(st::initialize(d.path, fresh({1}), err));
    st::recovery rec;
    REQUIRE(st::recover(d.path, rec, err));

    event_loop loop{256};
    REQUIRE(loop.init());
    st::wal w;
    REQUIRE(w.open(loop, d.path, rec, err));
    raft::options o;
    o.id = 1;
    o.async_writes = true;
    o.release_bytes = 4096;
    raft::node n(o, rec.state);
    n.set_loader([&](raft::index_t i, raft::term_t t, std::string& out) { return w.load(i, t, out); });
    raft::index_t applied = 0;
    const auto pump = [&] {
        for (int k = 0; k < 200; ++k)
        {
            bool moved = false;
            if (n.has_now())
            {
                for (const raft::entry& e : n.take_now().committed)
                    applied = e.index;
                moved = true;
            }
            if (!w.busy() && n.has_write())
            {
                const raft::ready r = n.take_write();
                bool ok = false;
                if (w.persist(r, n, [&](bool k2) { ok = k2; }))
                {
                    for (deadline t; t.left() && w.busy();)
                        loop.poll_completions(1);
                    REQUIRE(ok);
                }
                REQUIRE_FALSE(w.failed());
                n.write_done(r);
                moved = true;
            }
            if (!moved)
                break;
        }
    };
    for (int i = 0; i < 40 && n.current_role() != raft::role::leader; ++i)
    {
        n.tick();
        pump();
    }
    REQUIRE(n.current_role() == raft::role::leader);

    // Big entries, each written from where it lies, with small ones between them copied into the write.
    std::vector<std::string> big;
    std::vector<raft::index_t> at;
    for (int i = 0; i < 12; ++i)
    {
        std::string b(10000 + i * 37, static_cast<char>('a' + i));
        b[i] = '\0';
        big.push_back(b);
        const raft::proposal p = n.propose(b);
        REQUIRE(p.status == raft::propose_status::ok);
        at.push_back(p.index);
        REQUIRE(n.propose("small" + std::to_string(i)).status == raft::propose_status::ok);
    }
    pump();
    REQUIRE(applied == n.last_index());

    size_t away = 0;
    for (raft::index_t i = n.first_index(); i <= n.last_index(); ++i)
        away += n.entry_at(i)->data.away() ? 1 : 0;
    CHECK(away == big.size());
    CHECK(n.held_bytes() < 4096);
    for (size_t k = 0; k < big.size(); ++k)
    {
        std::string out;
        REQUIRE(w.load(at[k], n.entry_at(at[k])->term, out));
        CHECK(out == big[k]);
        CHECK_FALSE(w.load(at[k], n.entry_at(at[k])->term + 1, out));
    }

    // A compaction rotates: the released entries after it stay in the older segment and are read back from there.
    const raft::index_t keep_from = at[9];
    REQUIRE(n.compact(keep_from - 1, "sm-state"));
    pump();
    for (int i = 0; i < 50; ++i)
        loop.poll_completions(1);
    CHECK(fs::file_size(d.path + "/" + st::segment_name(2)) < 100);
    st::recovery back;
    REQUIRE(st::recover(d.path, back, err));
    CHECK(back.notes.empty());
    REQUIRE(back.state.log.size() == n.last_index() - keep_from + 1);
    for (size_t k = 9; k < big.size(); ++k)
    {
        CHECK(back.state.log[at[k] - keep_from].data == big[k]);
        std::string out;
        REQUIRE(w.load(at[k], n.entry_at(at[k])->term, out));
        CHECK(out == big[k]);
    }

    w.retire();
    loop.shutdown_ring();
}
