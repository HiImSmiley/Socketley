// test_raft_group: raft_group (shared/cluster/raft_group.h, L18) as the stream's controller hosts it -- three groups
// on one real io_uring loop, each with its own WAL in its own directory, their messages carried by an in-memory
// transport that the test delivers by hand:
//
//   * an election: exactly one leader, every member told of it (on_soft)
//   * proposals applied on every member, in the leader's order, each once
//   * a member stopped and opened again from its directory recovers (its snapshot handed back as `data`, the rest
//     replayed through apply) and catches up with what was committed while it was away
//   * compaction every N applied (snapshot_of asked, the WAL's segments rotated), and a member so far behind that the
//     leader's log no longer holds what it lacks given the snapshot (apply's restore)
//
// What each part would catch: messages sent before their ready is durable or out of order with it, entries applied
// twice or skipped, a recovered snapshot not handed to the owner, compaction never asked or a restore not applied.

#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include "shared/loop/event_loop.h"
#include "shared/cluster/raft.h"
#include "shared/cluster/raft_group.h"

#include <algorithm>
#include <cstdlib>
#include <deque>
#include <filesystem>
#include <map>
#include <memory>
#include <string>
#include <vector>

namespace raft = socketley::raft;
namespace fs = std::filesystem;

namespace
{

struct tmpdir
{
    std::string path;
    tmpdir()
    {
        std::string tmpl = (fs::temp_directory_path() / "socketley-raftgroup-XXXXXX").string();
        path = ::mkdtemp(tmpl.data());
    }
    ~tmpdir()
    {
        std::error_code ec;
        fs::remove_all(path, ec);
    }
};

// A member's state machine: the proposals' data in the order applied, a snapshot the lines joined.
std::string join(const std::vector<std::string>& v)
{
    std::string s;
    for (const auto& x : v)
        s += x + "\n";
    return s;
}

std::vector<std::string> split(const std::string& s)
{
    std::vector<std::string> v;
    for (size_t at = 0; at < s.size();)
    {
        const size_t nl = s.find('\n', at);
        v.push_back(s.substr(at, nl - at));
        at = nl + 1;
    }
    return v;
}

struct member
{
    raft::node_id id;
    std::string dir;
    std::unique_ptr<raft::raft_group> g;
    // Groups stopped for a restart: kept (their WALs stay registered with the loop) until the loop is shut.
    std::vector<std::unique_ptr<raft::raft_group>> stopped;
    std::vector<std::string> sm;
    raft::soft_state soft;
    int restores = 0, snapshots_asked = 0;
    bool fatal = false;
    // What the WAL said when it went fatal: its error, so a failed check names the write, the fsync or the ring.
    std::string fatal_why;
    bool up() const { return g && g->is_open(); }
};

struct cluster
{
    event_loop loop{256};
    tmpdir root;
    std::map<raft::node_id, member> m;
    std::deque<raft::message> wire;
    uint64_t compact_every = 1000;

    cluster()
    {
        REQUIRE(loop.init());
        for (raft::node_id id : {1, 2, 3})
        {
            member& x = m[id];
            x.id = id;
            x.dir = root.path + "/n" + std::to_string(id);
            fs::create_directories(x.dir);
        }
    }

    ~cluster()
    {
        loop.shutdown_ring();
    }

    bool open(raft::node_id id)
    {
        member& x = m[id];
        raft::options o;
        o.id = id;
        o.seed = id * 7919;
        raft::persisted fresh;
        fresh.snap.voters = {1, 2, 3};
        raft::raft_group::hooks h;
        h.send = [this](const raft::message& msg) { wire.push_back(msg); };
        h.apply = [&x](const std::shared_ptr<const raft::snapshot>& restore, const std::vector<raft::entry>& committed) {
            if (restore)
            {
                x.sm = split(restore->data);
                ++x.restores;
            }
            for (const raft::entry& e : committed)
                if (e.type == raft::entry_type::normal && !e.data.empty())
                    x.sm.push_back(e.data);
        };
        h.snapshot_of = [&x]() {
            ++x.snapshots_asked;
            return join(x.sm);
        };
        h.on_soft = [&x](const raft::soft_state& s) { x.soft = s; };
        h.on_fatal = [&x](const std::string& why) {
            x.fatal = true;
            x.fatal_why = why;
        };
        x.g = std::make_unique<raft::raft_group>();
        x.g->compact_every = compact_every;
        std::string data, why;
        if (!x.g->open(loop, x.dir, o, &fresh, std::move(h), data, why))
        {
            INFO(why);
            return false;
        }
        // The recovered snapshot's state machine, loaded before anything is applied.
        x.sm = split(data);
        return true;
    }

    void stop(raft::node_id id)
    {
        member& x = m[id];
        settle();
        x.g->stop();
        x.stopped.push_back(std::move(x.g));
    }

    // Messages delivered, completions reaped, a tick now and then; `ticks` rounds.
    void run(int ticks)
    {
        for (int t = 0; t < ticks; ++t)
        {
            for (auto& [id, x] : m)
                if (x.up())
                    x.g->tick();
            settle();
        }
    }

    // Whether a member's WAL has a chain on the ring.
    bool writing()
    {
        for (auto& [id, x] : m)
            if (x.up() && x.g->wal_for_test().busy())
                return true;
        return false;
    }

    // Until nothing is on the wire and no write is in flight (a bounded number of rounds).
    void settle()
    {
        for (int round = 0; round < 2000; ++round)
        {
            loop.poll_completions(0);
            if (wire.empty())
            {
                // A write or fsync still running is waited out, a millisecond at a time (two seconds at most): a
                // round is not time, and on a disk whose fsync takes milliseconds (ext4) a round that went on
                // without it ticked the members into elections while their votes were still being written.
                loop.poll_completions(1);
                for (int w = 0; w < 2000 && wire.empty() && writing(); ++w)
                    loop.poll_completions(1);
                if (wire.empty())
                    return;
            }
            while (!wire.empty())
            {
                raft::message msg = std::move(wire.front());
                wire.pop_front();
                auto it = m.find(msg.to);
                if (it != m.end() && it->second.up())
                    it->second.g->step(msg);
            }
        }
    }

    raft::node_id leader()
    {
        raft::node_id l = raft::no_node;
        int n = 0;
        for (auto& [id, x] : m)
            if (x.up() && x.g->core().current_role() == raft::role::leader)
            {
                l = id;
                ++n;
            }
        return n == 1 ? l : raft::no_node;
    }

    // Until every member that is up has applied all the leader has committed, and the leader has committed all it
    // holds (an fsync still in flight leaves a member behind after settle(): under load, often). Bounded. A tick every
    // twentieth round only: ticks are rounds here, not time, and a slow disk must not make them election timeouts.
    void caught_up(int rounds = 20000)
    {
        for (int i = 0; i < rounds; ++i)
        {
            if (i % 20 != 0)
            {
                settle();
                continue;
            }
            const raft::node_id l = leader();
            if (l != raft::no_node)
            {
                const raft::index_t want = m[l].g->core().last_index();
                bool all = m[l].g->core().commit_index() == want;
                for (auto& [id, x] : m)
                    all = all && (!x.up() || x.g->applied() == want);
                if (all)
                    return;
            }
            run(1);
        }
    }

    raft::node_id elect()
    {
        // An election's votes are persisted before they count: under load its rounds take long, so many of them.
        for (int i = 0; i < 2000 && leader() == raft::no_node; ++i)
            run(1);
        run(5);
        return leader();
    }

    // `n` proposals at the leader, each data "<tag>-<i>", the cluster run until all are applied everywhere up.
    void propose(const std::string& tag, int n)
    {
        for (int i = 0; i < n; ++i)
        {
            const raft::node_id l = leader();
            REQUIRE(l != raft::no_node);
            REQUIRE(m[l].g->propose(tag + "-" + std::to_string(i)).status == raft::propose_status::ok);
            if (i % 7 == 0)
                settle();
        }
        caught_up();
    }
};

std::vector<std::string> expected(std::initializer_list<std::pair<const char*, int>> parts)
{
    std::vector<std::string> v;
    for (const auto& [tag, n] : parts)
        for (int i = 0; i < n; ++i)
            v.push_back(std::string(tag) + "-" + std::to_string(i));
    return v;
}

}   // namespace

TEST_CASE("three groups on one loop: one leader, proposals applied everywhere in order, once")
{
    cluster c;
    for (raft::node_id id : {1, 2, 3})
        REQUIRE(c.open(id));
    const raft::node_id l = c.elect();
    REQUIRE(l != raft::no_node);
    for (auto& [id, x] : c.m)
    {
        INFO("member " << id);
        CHECK(x.soft.leader == l);
        CHECK(x.sm.empty());
        CHECK_MESSAGE(!x.fatal, "the WAL went fatal: " << x.fatal_why);
    }
    c.propose("a", 40);
    const auto want = expected({{"a", 40}});
    for (auto& [id, x] : c.m)
    {
        INFO("member " << id);
        CHECK(x.sm == want);
        CHECK(x.g->applied() == c.m[l].g->applied());
    }
    // A follower refuses a proposal; nothing it says is applied.
    const raft::node_id f = l == 1 ? 2 : 1;
    CHECK(c.m[f].g->propose("not-at-leader").status == raft::propose_status::not_leader);
    c.run(10);
    CHECK(c.m[l].sm == want);
}

TEST_CASE("a member stopped and opened again recovers from its directory and catches up")
{
    cluster c;
    for (raft::node_id id : {1, 2, 3})
        REQUIRE(c.open(id));
    raft::node_id l = c.elect();
    REQUIRE(l != raft::no_node);
    c.propose("a", 25);
    const raft::node_id down = l == 3 ? 2 : 3;
    c.stop(down);
    // Two of three commit on their own.
    c.propose("b", 15);
    for (auto& [id, x] : c.m)
        if (id != down)
            CHECK(x.sm == expected({{"a", 25}, {"b", 15}}));
    REQUIRE(c.open(down));
    c.caught_up();
    CHECK(c.m[down].sm == expected({{"a", 25}, {"b", 15}}));
    CHECK(c.m[down].restores == 0);   // the leader's log still held all it lacked

    // And the leader itself stopped: the others elect another, which has every committed entry.
    l = c.leader();
    REQUIRE(l != raft::no_node);
    c.stop(l);
    const raft::node_id l2 = c.elect();
    REQUIRE(l2 != raft::no_node);
    CHECK(l2 != l);
    c.propose("c", 10);
    REQUIRE(c.open(l));
    c.caught_up();
    for (auto& [id, x] : c.m)
    {
        INFO("member " << id);
        CHECK(x.sm == expected({{"a", 25}, {"b", 15}, {"c", 10}}));
        CHECK_MESSAGE(!x.fatal, "the WAL went fatal: " << x.fatal_why);
    }
}

TEST_CASE("compaction every N applied, a restart from the snapshot, and a member far behind given it")
{
    cluster c;
    c.compact_every = 10;
    for (raft::node_id id : {1, 2, 3})
        REQUIRE(c.open(id));
    const raft::node_id l = c.elect();
    REQUIRE(l != raft::no_node);
    c.propose("a", 35);
    for (auto& [id, x] : c.m)
    {
        INFO("member " << id);
        // Asked every 10 applied, checked after each batch applied: 36 entries (35 and a leader's no-op) in batches of
        // any size (one alone, under load) ask once at least, at an index of 10 at least.
        CHECK(x.snapshots_asked >= 1);
        CHECK(x.g->core().current_snapshot().index >= 10);
        bool snap_file = false;
        for (const auto& e : fs::directory_iterator(x.dir))
            snap_file |= e.path().filename().string().find("snap") != std::string::npos;
        CHECK(snap_file);
    }

    // A follower restarted: its state machine comes back from its own snapshot plus the entries after it.
    const raft::node_id f = l == 1 ? 2 : 1;
    c.stop(f);
    REQUIRE(c.open(f));
    // The snapshot's part, before anything is applied: its index is 10 at least (checked above), and one entry of it is
    // the leader's no-op, so nine proposals at least.
    CHECK(c.m[f].sm.size() >= 9);
    c.caught_up();
    CHECK(c.m[f].sm == expected({{"a", 35}}));

    // The third member away while the leader applies and compacts well past it: the leader sends its snapshot.
    const raft::node_id away = 6 - l - f;
    c.stop(away);
    c.propose("b", 40);
    INFO("leader now " << c.leader() << ", member " << l << " applied " << c.m[l].g->applied() << ", the away one "
         << c.m[away].stopped.back()->applied());
    REQUIRE(c.m[l].g->core().current_snapshot().index > c.m[away].stopped.back()->applied());
    REQUIRE(c.open(away));
    c.caught_up();
    CHECK(c.m[away].restores >= 1);
    for (auto& [id, x] : c.m)
    {
        INFO("member " << id);
        CHECK(x.sm == expected({{"a", 35}, {"b", 40}}));
        CHECK_MESSAGE(!x.fatal, "the WAL went fatal: " << x.fatal_why);
    }
}

TEST_CASE("a member stopped with its snapshot's chain on the ring and opened again at once: neither instance fatal, its state whole")
{
    // raft_group::stop() neither drains its WAL nor takes it off the ring. A compaction's chain still queued there --
    // the snapshot's .tmp written, fsynced and renamed, the next segment written -- meets the directory recovered and
    // opened again: recovery removes the .tmp, the old chain's rename fails, and the stopped group says it is fatal.
    cluster c;
    c.compact_every = 5;
    for (raft::node_id id : {1, 2, 3})
        REQUIRE(c.open(id));
    const raft::node_id l = c.elect();
    REQUIRE(l != raft::no_node);
    const raft::node_id f = l == 1 ? 2 : 1;
    const int asked = c.m[f].snapshots_asked;
    for (int i = 0; i < 5; ++i)
        REQUIRE(c.m[l].g->propose("a-" + std::to_string(i)).status == raft::propose_status::ok);
    // A message at a time until the follower asks its state machine for a snapshot: its chain is then on the ring.
    // With nothing to deliver a round waits up to 1 ms for a completion, and ticks come only while no WAL writes:
    // ticks are rounds here, not time, and an fsync slower than the rounds left the members busy until the end,
    // or made them election timeouts (on cachyos with vm.dirty_bytes at 4 GiB).
    bool caught = false;
    for (int round = 0, quiet = 0; round < 20000 && !caught; ++round)
    {
        bool writing = false;
        for (auto& [id, x] : c.m)
            writing = writing || (x.up() && x.g->wal_for_test().busy());
        if (!writing && ++quiet % 50 == 0)
            for (auto& [id, x] : c.m)
                if (x.up())
                    x.g->tick();
        if (!c.wire.empty())
        {
            raft::message msg = std::move(c.wire.front());
            c.wire.pop_front();
            auto it = c.m.find(msg.to);
            if (it != c.m.end() && it->second.up())
                it->second.g->step(msg);
        }
        else
            c.loop.poll_completions(1);
        caught = c.m[f].snapshots_asked > asked;
    }
    REQUIRE(caught);
    // Stopped and opened again at once, on the same directory and ring.
    c.m[f].g->stop();
    c.m[f].stopped.push_back(std::move(c.m[f].g));
    REQUIRE(c.open(f));
    c.caught_up();
    for (int i = 0; i < 200; ++i)
        c.loop.poll_completions(1);
    CHECK_MESSAGE(!c.m[f].fatal, "a WAL went fatal: " << c.m[f].fatal_why);
    CHECK(c.m[f].sm == expected({{"a", 5}}));
    for (auto& [id, x] : c.m)
    {
        INFO("member " << id);
        CHECK(x.sm == expected({{"a", 5}}));
    }
}

TEST_CASE("a leader whose ring has no room defers its write: it does not count itself until it is written")
{
    // A WAL that finds the ring full this moment defers (storage::wal::deferred()); a group that took that for "nothing
    // to write" went on as though it were durable, so the leader counted its own disk toward a commit it did not hold.
    // The followers' quorum may commit it meanwhile, and every member apply it: their disks hold it.
    cluster c;
    for (raft::node_id id : {1, 2, 3})
        REQUIRE(c.open(id));
    for (int i = 0; i < 400 && c.leader() == raft::no_node; ++i)
        c.run(1);
    const raft::node_id l = c.leader();
    REQUIRE(l != raft::no_node);
    c.caught_up();

    raft::raft_group& g = *c.m[l].g;
    g.wal_for_test().room_for_test = [](unsigned) { return false; };
    REQUIRE(g.propose("held").status == raft::propose_status::ok);
    // Delivered and reaped, no ticks: a leader that sends nothing while its ready waits would be deposed by the
    // followers' election timeouts, and its unwritten entry rightly lost with it.
    for (int i = 0; i < 20; ++i)
        c.settle();
    CHECK(c.leader() == l);
    CHECK(g.core().stable_index() < g.core().last_index());
    for (auto& [id, x] : c.m)
    {
        CAPTURE(id);
        CHECK_FALSE(x.fatal);
    }

    g.wal_for_test().room_for_test = nullptr;
    // Every member applied it already, so only a tick, step or proposal asks the leader's WAL again.
    c.run(5);
    c.caught_up();
    for (auto& [id, x] : c.m)
    {
        CAPTURE(id);
        CHECK_FALSE(x.fatal);
        CHECK(std::count(x.sm.begin(), x.sm.end(), "held") == 1);
    }
    CHECK(g.core().stable_index() == g.core().last_index());
}
