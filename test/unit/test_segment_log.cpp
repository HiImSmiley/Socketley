#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <functional>
#include <thread>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "shared/loop/event_loop.h"
#include "shared/persist/segment_log.h"
#include "shared/util/logging.h"

namespace sl = socketley::seglog;
namespace fs = std::filesystem;

// A wait on the ring bounded by the clock, not by turns: a loaded machine's sync can take seconds.
struct deadline
{
    std::chrono::steady_clock::time_point end = std::chrono::steady_clock::now() + std::chrono::seconds(60);
    bool left() const { return std::chrono::steady_clock::now() < end; }
};

namespace
{

struct tmpdir
{
    std::string path;
    tmpdir()
    {
        char t[] = "/tmp/test_segment_log.XXXXXX";
        path = ::mkdtemp(t);
    }
    ~tmpdir()
    {
        std::error_code ec;
        fs::remove_all(path, ec);
    }
};

std::string batch_of(const std::vector<std::string>& values, int64_t ts = 1700000000000)
{
    sl::batch_builder b(ts);
    for (const auto& v : values)
        b.add(ts, "k-" + v, false, v, false);
    return b.finish();
}

struct harness
{
    event_loop loop{256};
    std::unique_ptr<sl::ring_owner> ring;
    harness()
    {
        REQUIRE(loop.init());
        ring = std::make_unique<sl::ring_owner>(loop);
    }
    // Every chain the logs have in flight answered.
    void settle(sl::log& l)
    {
        for (deadline t; t.left();)
        {
            l.end_of_turn(1700000000000);
            loop.poll_completions(1);
            if (l.high_watermark() == l.end())
                return;
        }
        FAIL("the log never became durable");
    }
};

std::vector<std::string> read_values(sl::log& l, int64_t from)
{
    std::vector<std::string> out;
    int64_t at = from;
    for (int guard = 0; guard < 1000; ++guard)
    {
        sl::span s;
        REQUIRE(l.read(at, 1u << 20, s) == sl::read_status::ok);
        if (s.len == 0)
            break;
        std::string buf(s.len, '\0');
        REQUIRE(::pread(s.fd, buf.data(), s.len, static_cast<off_t>(s.pos)) == static_cast<ssize_t>(s.len));
        size_t p = 0;
        int64_t next = at;
        while (p + sl::batch_prefix <= buf.size())
        {
            sl::batch_view b;
            const char* why = nullptr;
            if (!sl::batch_view::parse(buf.data() + p, buf.size() - p, b, why))
                break;
            REQUIRE(b.crc_ok(buf.data() + p));
            sl::for_each_record(buf.data() + p, b, [&](const sl::record_view& r) {
                if (r.offset >= at)
                    out.emplace_back(r.value);
            });
            next = b.last_offset() + 1;
            p += b.size();
        }
        if (next == at)
            break;
        at = next;
    }
    return out;
}

}   // namespace

TEST_CASE("appended batches take the next offsets in place, become durable, and read back as spans")
{
    tmpdir d;
    harness h;
    sl::log::recovered rec;
    std::string why;
    auto l = sl::log::open(*h.ring, d.path + "/p0", {}, rec, why);
    REQUIRE(l);
    CHECK(l->end() == 0);
    std::string a = batch_of({"a", "b", "c"}), b = batch_of({"d"});
    sl::log::appended out;
    REQUIRE(l->append(a.data(), static_cast<uint32_t>(a.size()), 0, 0, false, nullptr, out));
    CHECK(out.base == 0);
    CHECK(out.last == 2);
    // The offset is written into the batch where it lies, and its CRC still holds.
    CHECK(sl::load_be64(a.data()) == 0);
    REQUIRE(l->append(b.data(), static_cast<uint32_t>(b.size()), 0, 0, false, nullptr, out));
    CHECK(out.base == 3);
    CHECK(sl::load_be64(b.data()) == 3);
    CHECK(l->high_watermark() == 0);
    bool told = false;
    l->when_durable(4, [&](bool ok) { told = ok; });
    h.settle(*l);
    CHECK(told);
    CHECK(l->high_watermark() == 4);
    CHECK(read_values(*l, 0) == std::vector<std::string>{"a", "b", "c", "d"});
    CHECK(read_values(*l, 2) == std::vector<std::string>{"c", "d"});
    sl::span s;
    CHECK(l->read(5, 100, s) == sl::read_status::out_of_range);
    CHECK(l->read(4, 100, s) == sl::read_status::ok);
    CHECK(s.len == 0);
}

TEST_CASE("a full segment rolls, and every offset reads back across the segments")
{
    tmpdir d;
    harness h;
    sl::options o;
    o.segment_bytes = 400;
    sl::log::recovered rec;
    std::string why;
    auto l = sl::log::open(*h.ring, d.path + "/p0", o, rec, why);
    REQUIRE(l);
    std::vector<std::string> owned;
    std::vector<std::string> want;
    for (int i = 0; i < 20; ++i)
    {
        owned.push_back(batch_of({"v" + std::to_string(i)}));
        sl::log::appended out;
        REQUIRE(l->append(owned.back().data(), static_cast<uint32_t>(owned.back().size()), 0, 0, false, nullptr, out));
        want.push_back("v" + std::to_string(i));
        h.settle(*l);
    }
    CHECK(l->segment_count() > 3);
    CHECK(read_values(*l, 0) == want);
    CHECK(read_values(*l, 13).front() == "v13");
}

TEST_CASE("a start cuts the last segment at the last whole batch, wherever it was torn or flipped")
{
    tmpdir d;
    std::string whole;
    {
        harness h;
        sl::log::recovered rec;
        std::string why;
        auto l = sl::log::open(*h.ring, d.path + "/p0", {}, rec, why);
        REQUIRE(l);
        for (int i = 0; i < 3; ++i)
        {
            std::string b = batch_of({"x" + std::to_string(i), "y" + std::to_string(i)});
            sl::log::appended out;
            REQUIRE(l->append_copy(b, 0, out));
        }
        h.settle(*l);
    }
    const std::string file = d.path + "/p0/00000000000000000000.log";
    {
        std::ifstream in(file, std::ios::binary);
        whole.assign(std::istreambuf_iterator<char>(in), {});
    }
    // The last batch starts where the first two end.
    sl::batch_view b0, b1;
    const char* why0 = nullptr;
    REQUIRE(sl::batch_view::parse(whole.data(), whole.size(), b0, why0));
    REQUIRE(sl::batch_view::parse(whole.data() + b0.size(), whole.size() - b0.size(), b1, why0));
    const size_t last = b0.size() + b1.size();
    const auto reopen = [&](const std::string& bytes, int64_t& end, uint64_t& torn) {
        {
            std::ofstream outf(file, std::ios::binary | std::ios::trunc);
            outf << bytes;
        }
        harness h;
        sl::log::recovered rec;
        std::string why;
        auto l = sl::log::open(*h.ring, d.path + "/p0", {}, rec, why);
        REQUIRE(l);
        end = l->end();
        torn = rec.torn_bytes;
        // What follows is appended right behind what was kept, and reads.
        std::string next = batch_of({"after"});
        sl::log::appended out;
        REQUIRE(l->append_copy(next, 0, out));
        CHECK(out.base == end);
        h.settle(*l);
        const auto vals = read_values(*l, 0);
        REQUIRE(!vals.empty());
        CHECK(vals.back() == "after");
    };
    for (size_t cut = last; cut < whole.size(); ++cut)
    {
        int64_t end = 0;
        uint64_t torn = 0;
        reopen(whole.substr(0, cut), end, torn);
        CHECK(end == 4);
        CHECK(torn == cut - last);
    }
    for (size_t at = last + 21; at < whole.size(); at += 7)
    {
        std::string flipped = whole;
        flipped[at] ^= 0x10;
        int64_t end = 0;
        uint64_t torn = 0;
        reopen(flipped, end, torn);
        CHECK(end == 4);
        CHECK(torn == whole.size() - last);
    }
    // The last batch's base offset, which its CRC does not cover, moved past what its segment's index can hold from the
    // segment's base (INT32_MAX, where append() rolls): cut there as torn, not taken with offsets a read would then
    // look up in the wrong place -- and not the end past INT64_MAX that one near its top would give.
    for (const int64_t past : {int64_t{1} << 31, (int64_t{1} << 32) + 4, INT64_MAX - 1})
    {
        std::string moved = whole;
        sl::store_be64(moved.data() + last, past);
        int64_t end = 0;
        uint64_t torn = 0;
        reopen(moved, end, torn);
        CHECK(end == 4);
        CHECK(torn == whole.size() - last);
    }
}

TEST_CASE("a start cuts a sealed segment's batch whose offsets run into the next segment's")
{
    tmpdir d;
    {
        harness h;
        sl::log::recovered rec;
        std::string why;
        auto l = sl::log::open(*h.ring, d.path + "/p0", {}, rec, why);
        REQUIRE(l);
        sl::log::appended out;
        for (int i = 0; i < 3; ++i)
            REQUIRE(l->append_copy(batch_of({"a" + std::to_string(i), "b" + std::to_string(i)}), 0, out));
        h.settle(*l);
        REQUIRE(l->roll(why));
        for (int i = 3; i < 5; ++i)
            REQUIRE(l->append_copy(batch_of({"a" + std::to_string(i), "b" + std::to_string(i)}), 0, out));
        h.settle(*l);
        REQUIRE(l->segment_count() == 2);
    }
    // The first segment's last batch (offsets 4-5) given a base in the second's (6 on): its CRC does not cover it.
    const std::string file = d.path + "/p0/00000000000000000000.log";
    std::string whole;
    {
        std::ifstream in(file, std::ios::binary);
        whole.assign(std::istreambuf_iterator<char>(in), {});
    }
    sl::batch_view b0, b1;
    const char* why0 = nullptr;
    REQUIRE(sl::batch_view::parse(whole.data(), whole.size(), b0, why0));
    REQUIRE(sl::batch_view::parse(whole.data() + b0.size(), whole.size() - b0.size(), b1, why0));
    const size_t last = b0.size() + b1.size();
    sl::store_be64(whole.data() + last, 7);
    {
        std::ofstream outf(file, std::ios::binary | std::ios::trunc);
        outf << whole;
    }
    ::unlink((d.path + "/p0/.clean").c_str());
    harness h;
    sl::log::recovered rec;
    std::string why;
    auto l = sl::log::open(*h.ring, d.path + "/p0", {}, rec, why);
    REQUIRE(l);
    CHECK(l->end() == 4);
    CHECK(l->segment_count() == 1);
    CHECK(rec.torn_bytes == whole.size() - last);
    sl::log::appended out;
    REQUIRE(l->append_copy(batch_of({"after"}), 0, out));
    CHECK(out.base == 4);
    h.settle(*l);
    const auto vals = read_values(*l, 0);
    REQUIRE(vals.size() == 5);
    CHECK(vals.back() == "after");
}

TEST_CASE("retention lets go of whole old segments, never the one written last, and moves the start")
{
    tmpdir d;
    harness h;
    sl::options o;
    o.segment_bytes = 300;
    o.retention_ms = 1000;
    o.delete_delay_ms = 0;
    sl::log::recovered rec;
    std::string why;
    auto l = sl::log::open(*h.ring, d.path + "/p0", o, rec, why);
    REQUIRE(l);
    for (int i = 0; i < 12; ++i)
    {
        // A write slower than 1 ms on a loaded machine hands the next 10 s to the ring; each append here asks anew.
        h.loop.disk_gate().reopen();
        sl::log::appended out;
        REQUIRE(l->append_copy(batch_of({"old" + std::to_string(i)}, 1000), 0, out));
        h.settle(*l);
    }
    const size_t segs = l->segment_count();
    REQUIRE(segs > 2);
    // Each small append was written from the loop, none handed to the ring's workers.
    CHECK(h.ring->inline_writes >= 12);
    CHECK(h.ring->ring_writes == 0);
    l->retain(1000 + 500);
    CHECK(l->segment_count() == segs);
    l->retain(1000 + 5000);
    CHECK(l->segment_count() == 1);
    CHECK(l->start() > 0);
    CHECK(l->end() == 12);
    sl::span s;
    CHECK(l->read(0, 100, s) == sl::read_status::out_of_range);
    CHECK(!read_values(*l, l->start()).empty());
    // The unlinks the retains handed to the ring answered before it goes, as a shard's stop waits for them.
    for (deadline t; t.left() && !h.ring->drained();)
        h.loop.poll_completions(1);
    CHECK(h.ring->drained());
}

TEST_CASE("a compaction keeps the newest record of each key at its own offset")
{
    tmpdir d;
    harness h;
    sl::options o;
    o.segment_bytes = 250;
    sl::log::recovered rec;
    std::string why;
    auto l = sl::log::open(*h.ring, d.path + "/p0", o, rec, why);
    REQUIRE(l);
    for (int i = 0; i < 30; ++i)
    {
        sl::batch_builder b(1700000000000);
        b.add(1700000000000, "key" + std::to_string(i % 3), false, "v" + std::to_string(i), false);
        sl::log::appended out;
        REQUIRE(l->append_copy(b.finish(), 0, out));
        h.settle(*l);
    }
    // Under min.compaction.lag.ms of a minute, records a second old are left alone, and an hour later taken.
    CHECK_FALSE(l->plan_compaction(1700000001000, 86400000, 60000));
    auto plan = l->plan_compaction(1700000000000 + 3600000, 86400000, 60000);
    REQUIRE(plan);
    plan->run();
    REQUIRE(plan->ok);
    CHECK(plan->bytes_after < plan->bytes_before);
    CHECK(l->apply_compaction(*plan, 1700000000000));
    const auto vals = read_values(*l, 0);
    // The newest of each key is there; the active segment may still hold older ones.
    for (const char* v : {"v27", "v28", "v29"})
        CHECK(std::find(vals.begin(), vals.end(), v) != vals.end());
    CHECK(vals.size() < 30);
    CHECK(l->end() == 30);
}

TEST_CASE("a compaction writes nothing for a segment it drops nothing from, and a store's log lets go of those it empties")
{
    tmpdir d;
    harness h;
    sl::options o;
    o.segment_bytes = 250;
    sl::log::recovered rec;
    std::string why;
    auto l = sl::log::open(*h.ring, d.path + "/p0", o, rec, why);
    REQUIRE(l);
    const auto put = [&](const std::string& key, const std::string& value) {
        sl::batch_builder b(1700000000000);
        b.add(1700000000000, key, false, value, false);
        sl::log::appended out;
        REQUIRE(l->append_copy(b.finish(), 0, out));
        h.settle(*l);
    };
    // Six keys written once, then one key written over and over: a store's hot object beside the rest.
    for (int i = 0; i < 6; ++i)
        put("live" + std::to_string(i), "l" + std::to_string(i));
    for (int i = 0; i < 40; ++i)
        put("hot", "v" + std::to_string(i));
    const size_t before = l->segment_count();
    REQUIRE(before > 8);
    auto plan = l->plan_compaction(1700000000000 + 3600000, 86400000, 0);
    REQUIRE(plan);
    plan->drop_empty = true;
    plan->run();
    REQUIRE(plan->ok);
    // The first segment holds only keys written once: nothing of it is dropped, so no file is written for it.
    CHECK(std::none_of(plan->out.begin(), plan->out.end(), [](const auto& out) { return out.base == 0; }));
    CHECK_FALSE(fs::exists(d.path + "/p0/00000000000000000000.log.cleaned"));
    CHECK(plan->bytes_after < plan->bytes_before);
    REQUIRE(l->apply_compaction(*plan, 1700000000000));
    // The segments the hot key's old records filled are gone, the first one and the active one kept.
    CHECK(l->segment_count() <= 4);
    CHECK(l->start() == 0);
    for (deadline t; t.left() && !h.ring->drained();)
        h.loop.poll_completions(1);
    size_t logs = 0;
    for (const auto& e : fs::directory_iterator(d.path + "/p0"))
        logs += e.path().extension() == ".log";
    CHECK(logs == l->segment_count());
    const auto has = [](const std::vector<std::string>& vals, const std::string& v) {
        return std::find(vals.begin(), vals.end(), v) != vals.end();
    };
    auto vals = read_values(*l, 0);
    for (int i = 0; i < 6; ++i)
        CHECK(has(vals, "l" + std::to_string(i)));
    CHECK(has(vals, "v39"));
    CHECK_FALSE(has(vals, "v20"));
    CHECK(l->end() == 46);
    // A start reads the log with the gaps the dropped segments left.
    l.reset();
    auto again = sl::log::open(*h.ring, d.path + "/p0", o, rec, why);
    REQUIRE(again);
    CHECK(again->end() == 46);
    vals = read_values(*again, 0);
    for (int i = 0; i < 6; ++i)
        CHECK(has(vals, "l" + std::to_string(i)));
    CHECK(has(vals, "v39"));
}

TEST_CASE("a compaction counts no record of an aborted or an open transaction as a key's newest")
{
    tmpdir d;
    harness h;
    sl::options o;
    o.segment_bytes = 250;
    sl::log::recovered rec;
    std::string why;
    auto l = sl::log::open(*h.ring, d.path + "/p0", o, rec, why);
    REQUIRE(l);
    const auto put = [&](const std::string& key, const std::string& value, int64_t pid) {
        sl::batch_builder b(1700000000000);
        b.add(1700000000000, key, false, value, false);
        sl::log::appended out;
        REQUIRE(l->append_copy(pid >= 0 ? b.finish(sl::attr::transactional, pid, 0, 0) : b.finish(), 0, out));
        h.settle(*l);
        return out.base;
    };
    put("a", "a-committed", -1);
    put("b", "b-committed", -1);
    const int64_t aborted_at = put("a", "a-aborted", 7);
    for (int i = 0; i < 12; ++i)
        put("fill", "f" + std::to_string(i), -1);
    const int64_t open_at = put("b", "b-open", 8);
    for (int i = 12; i < 24; ++i)
        put("fill", "f" + std::to_string(i), -1);
    auto plan = l->plan_compaction(1700000000000 + 3600000, 86400000, 0);
    REQUIRE(plan);
    plan->aborted.push_back({7, aborted_at, aborted_at});
    plan->stable_end = open_at;
    plan->run();
    REQUIRE(plan->ok);
    CHECK(l->apply_compaction(*plan, 1700000000000));
    const auto vals = read_values(*l, 0);
    const auto has = [&](const char* v) { return std::find(vals.begin(), vals.end(), v) != vals.end(); };
    CHECK(has("a-committed"));
    CHECK(has("b-committed"));
    CHECK_FALSE(has("a-aborted"));
    // The open transaction's record and all after it are as they were written.
    CHECK(has("b-open"));
    CHECK(has("f12"));
    CHECK_FALSE(has("f3"));
}

namespace
{

// The shard's room thread as a test runs it: each room on a thread of its own, held until released, its completion
// called when the test says.
struct room_runner
{
    std::vector<std::pair<std::thread, std::function<void()>>> jobs;
    std::atomic<bool> hold{false};
    void attach(sl::ring_owner& ring)
    {
        ring.room_runner = [this](std::function<void()> work, std::function<void()> done) {
            jobs.emplace_back(std::thread([this, work = std::move(work)] {
                                  while (hold.load())
                                      std::this_thread::sleep_for(std::chrono::milliseconds(1));
                                  work();
                              }),
                              std::move(done));
        };
    }
    void finish()
    {
        auto now = std::move(jobs);
        jobs.clear();
        for (auto& [t, done] : now)
        {
            t.join();
            done();
        }
    }
    ~room_runner()
    {
        hold = false;
        for (auto& [t, done] : jobs)
            t.join();
    }
};

sl::options room_options()
{
    sl::options o;
    o.room_bytes = 1u << 20;
    o.room_after = 64u << 10;
    return o;
}

uint64_t file_size(const std::string& path)
{
    struct stat st{};
    return ::stat(path.c_str(), &st) == 0 ? static_cast<uint64_t>(st.st_size) : 0;
}

std::string value_of(int i) { return "v" + std::to_string(i) + "-" + std::string(2000, 'a' + i % 26); }

void write_values(harness& h, room_runner& rooms, sl::log& l, int from, int to)
{
    for (int i = from; i < to; ++i)
    {
        sl::log::appended out;
        REQUIRE(l.append_copy(batch_of({value_of(i)}), 0, out));
        h.settle(l);
        rooms.finish();
    }
}

}   // namespace

TEST_CASE("a log written under always is given a room of zeros, and batches synced into it do not grow the file")
{
    tmpdir d;
    harness h;
    room_runner rooms;
    rooms.attach(*h.ring);
    sl::log::recovered rec;
    std::string why;
    auto l = sl::log::open(*h.ring, d.path + "/p0", room_options(), rec, why);
    REQUIRE(l);
    const std::string file = d.path + "/p0/00000000000000000000.log";
    write_values(h, rooms, *l, 0, 40);
    CHECK(h.ring->rooms >= 1);
    const uint64_t ahead = l->room_ahead();
    CHECK(ahead > 0);
    const uint64_t before = file_size(file);
    CHECK(before > l->bytes());
    write_values(h, rooms, *l, 40, 60);
    CHECK(file_size(file) == before);
    const auto vals = read_values(*l, 0);
    REQUIRE(vals.size() == 60);
    for (int i = 0; i < 60; ++i)
        CHECK(vals[static_cast<size_t>(i)] == value_of(i));
    // A clean stop cuts the zeros, so the file is its batches.
    l->close_clean();
    CHECK(file_size(file) == l->bytes());
}

TEST_CASE("room_rate_max is the stream's rate: this shard's own and what the others told it")
{
    for (const uint64_t others : {uint64_t{0}, uint64_t{100} << 20})
    {
        tmpdir d;
        harness h;
        room_runner rooms;
        rooms.attach(*h.ring);
        uint64_t told = 0;
        int asked = 0;
        h.ring->others_rate = [&](uint64_t own) {
            told = own;
            ++asked;
            return others;
        };
        // A window (250 ms) goes by: the others are asked once, told this shard's last whole window as a rate a second.
        h.ring->note_append(4096, 0);
        CHECK(asked == 0);
        h.ring->note_append(10, 300);
        CHECK(asked == 1);
        CHECK(told == 4096 * 4);
        CHECK(h.ring->owner_rate() == h.ring->write_rate() + others);
        // Eight more windows: the stream's rate held for two seconds, which is what the bound looks at.
        for (int w = 1; w <= 8; ++w)
            h.ring->note_append(10, 300 + w * 260);
        CHECK(h.ring->sustained_rate() >= others);
        sl::log::recovered rec;
        std::string why;
        auto opts = room_options();
        opts.room_rate_max = 64u << 20;
        auto l = sl::log::open(*h.ring, d.path + "/p0", opts, rec, why);
        REQUIRE(l);
        write_values(h, rooms, *l, 0, 40);
        CAPTURE(others);
        // This shard alone writes far below 64 MiB a second: its rooms are made unless the others make it more.
        if (others == 0)
        {
            CHECK(h.ring->rooms > 0);
            CHECK(h.ring->rooms_skipped == 0);
        }
        else
        {
            CHECK(h.ring->rooms == 0);
            CHECK(h.ring->rooms_skipped > 0);
        }
        const auto vals = read_values(*l, 0);
        REQUIRE(vals.size() == 40);
        for (int i = 0; i < 40; ++i)
            CHECK(vals[static_cast<size_t>(i)] == value_of(i));
    }
}

TEST_CASE("a burst past room_rate_max is let go of within half a second")
{
    harness h;
    // A burst: 64 MiB in one window, 256 MiB/s.
    h.ring->note_append(64u << 20, 0);
    CHECK(h.ring->write_rate() == (256ull << 20));
    h.ring->note_append(4096, 260);
    CHECK(h.ring->write_rate() == (256ull << 20));   // the last whole window's
    // Quiet after it: two windows later only the quiet one counts.
    h.ring->note_append(4096, 520);
    CHECK(h.ring->write_rate() < (1u << 20));
}

TEST_CASE("the room bound looks at a rate held for two seconds: a burst does not stop the rooms, a load does")
{
    harness h;
    // A burst of one window at 256 MiB/s, quiet before and after: never held for eight windows.
    h.ring->note_append(64u << 20, 0);
    for (int w = 1; w <= 10; ++w)
        h.ring->note_append(4096, w * 260);
    CHECK(h.ring->sustained_rate() < (1u << 20));
    // Eight windows in a row at 256 MiB/s: held, past a 64 MiB/s bound.
    for (int w = 11; w <= 19; ++w)
        h.ring->note_append(64u << 20, w * 260);
    CHECK(h.ring->sustained_rate() >= (256ull << 20));
    // The first quiet window ends it.
    h.ring->note_append(4096, 20 * 260);
    h.ring->note_append(4096, 21 * 260);
    CHECK(h.ring->sustained_rate() < (1u << 20));
}

TEST_CASE("a log on a shard written past room_rate_max a second begins no room, the disk's bandwidth not halved by zeros")
{
    tmpdir d;
    harness h;
    room_runner rooms;
    rooms.attach(*h.ring);
    sl::log::recovered rec;
    std::string why;
    auto opts = room_options();
    opts.room_rate_max = 1024;
    // Past the bound for two seconds first (eight windows of 16 KiB a second); the test's appends then come at time 0,
    // inside the last window.
    for (int w = 0; w <= 8; ++w)
        h.ring->note_append(4096, w * 260);
    REQUIRE(h.ring->sustained_rate() > 1024);
    auto l = sl::log::open(*h.ring, d.path + "/p0", opts, rec, why);
    REQUIRE(l);
    write_values(h, rooms, *l, 0, 40);
    CHECK(h.ring->rooms == 0);
    CHECK(h.ring->rooms_skipped > 0);
    CHECK(h.ring->write_rate() > 1024);
    CHECK(l->room_ahead() == 0);
    const auto vals = read_values(*l, 0);
    REQUIRE(vals.size() == 40);
    for (int i = 0; i < 40; ++i)
        CHECK(vals[static_cast<size_t>(i)] == value_of(i));
}

TEST_CASE("a log whose syncs carry large writes makes no room, and has one again once they grow small")
{
    tmpdir d;
    const std::string file = d.path + "/p0/00000000000000000000.log";
    std::vector<std::string> vals;
    uint64_t bytes = 0;
    {
        harness h;
        room_runner rooms;
        rooms.attach(*h.ring);
        sl::log::recovered rec;
        std::string why;
        auto l = sl::log::open(*h.ring, d.path + "/p0", room_options(), rec, why);
        REQUIRE(l);
        // Ten batches of 300 KiB, each synced on its own: rooms of the test's 1 MiB keep being needed.
        for (int i = 0; i < 10; ++i)
        {
            vals.push_back("big" + std::to_string(i) + std::string(300 << 10, 'a' + i));
            sl::log::appended out;
            REQUIRE(l->append_copy(batch_of({vals.back()}), 0, out));
            h.settle(*l);
            rooms.finish();
        }
        // At most the room made before the first sync said how large they are; none after, the log appending.
        CHECK(h.ring->rooms <= 1);
        CHECK(read_values(*l, 0) == vals);
        // Syncs grown small again: within a few, a room of written zeros is ahead of the end.
        const uint64_t rooms_before = h.ring->rooms;
        for (int i = 0; i < 30; ++i)
        {
            vals.push_back(value_of(i));
            sl::log::appended out;
            REQUIRE(l->append_copy(batch_of({vals.back()}), 0, out));
            h.settle(*l);
            rooms.finish();
        }
        CHECK(h.ring->rooms > rooms_before);
        CHECK(l->room_ahead() > 0);
        bytes = l->bytes();
        CHECK(read_values(*l, 0) == vals);
        // No close_clean: the process dies with its rooms on the disk.
    }
    harness h;
    sl::log::recovered rec;
    std::string why;
    auto l = sl::log::open(*h.ring, d.path + "/p0", {}, rec, why);
    REQUIRE(l);
    CHECK(rec.torn_bytes == 0);
    CHECK(l->end() == 40);
    CHECK(file_size(file) == bytes);
    CHECK(read_values(*l, 0) == vals);
}

TEST_CASE("after a crash a start walks the headers alone below the recovery point, and checks the CRC past it")
{
    tmpdir d;
    const std::string file = d.path + "/p0/00000000000000000000.log";
    std::vector<size_t> at;   // where each batch begins in the file
    {
        harness h;
        sl::log::recovered rec;
        std::string why;
        auto l = sl::log::open(*h.ring, d.path + "/p0", {}, rec, why);
        REQUIRE(l);
        size_t pos = 0;
        for (int i = 0; i < 25; ++i)
        {
            const std::string b = batch_of({"r" + std::to_string(i) + std::string(500, 'a' + i % 26)});
            at.push_back(pos);
            pos += b.size();
            sl::log::appended out;
            REQUIRE(l->append_copy(b, 0, out));
            h.settle(*l);
            // Twenty synced and said so; the last five synced after the recovery point was written.
            if (i == 19)
            {
                l->advance_recovery_point();
                CHECK(l->recovery_point() == 20);
            }
        }
        // No close_clean: the process dies.
    }
    // A byte of a record flipped below the recovery point and one past it, each inside its batch's CRC.
    std::string bytes;
    {
        std::ifstream in(file, std::ios::binary);
        bytes.assign(std::istreambuf_iterator<char>(in), {});
    }
    REQUIRE(bytes.size() > at[22] + 200);
    bytes[at[3] + 200] ^= 0x10;
    bytes[at[22] + 200] ^= 0x10;
    {
        std::ofstream out(file, std::ios::binary | std::ios::trunc);
        out << bytes;
    }
    harness h;
    sl::log::recovered rec;
    std::string why;
    auto l = sl::log::open(*h.ring, d.path + "/p0", {}, rec, why);
    REQUIRE(l);
    // Batch 3 is below the recovery point, which says it was synced: walked by its header, not read. Batch 22 is
    // past it: read with its CRC, which fails, so the log ends before it.
    CHECK(l->end() == 22);
    CHECK(rec.torn_bytes == bytes.size() - at[22]);
    // Read back from past the flipped one (read_values checks each batch's CRC).
    CHECK(read_values(*l, 4).size() == 18);
    // Appended right behind what was kept.
    sl::log::appended out;
    REQUIRE(l->append_copy(batch_of({"after"}), 0, out));
    CHECK(out.base == 22);
    h.settle(*l);
    CHECK(read_values(*l, 4).back() == "after");
}

TEST_CASE("a start after a crash cuts the room's zeros, counts nothing torn, and appends right behind the batches")
{
    tmpdir d;
    const std::string file = d.path + "/p0/00000000000000000000.log";
    uint64_t bytes = 0;
    {
        harness h;
        room_runner rooms;
        rooms.attach(*h.ring);
        sl::log::recovered rec;
        std::string why;
        auto l = sl::log::open(*h.ring, d.path + "/p0", room_options(), rec, why);
        REQUIRE(l);
        write_values(h, rooms, *l, 0, 50);
        REQUIRE(l->room_ahead() > 0);
        bytes = l->bytes();
        REQUIRE(file_size(file) > bytes);
        // No close_clean: the process dies with its room on the disk.
    }
    harness h;
    sl::log::recovered rec;
    std::string why;
    auto l = sl::log::open(*h.ring, d.path + "/p0", {}, rec, why);
    REQUIRE(l);
    CHECK(rec.torn_bytes == 0);
    CHECK(rec.note.empty());
    CHECK(l->end() == 50);
    CHECK(file_size(file) == bytes);
    sl::log::appended out;
    REQUIRE(l->append_copy(batch_of({"after"}), 0, out));
    CHECK(out.base == 50);
    h.settle(*l);
    const auto vals = read_values(*l, 0);
    REQUIRE(vals.size() == 51);
    CHECK(vals.back() == "after");
}

TEST_CASE("a sealed segment a crash left with its room keeps every later segment")
{
    tmpdir d;
    sl::options o = room_options();
    o.segment_bytes = 200u << 10;
    {
        harness h;
        room_runner rooms;
        rooms.attach(*h.ring);
        sl::log::recovered rec;
        std::string why;
        auto l = sl::log::open(*h.ring, d.path + "/p0", o, rec, why);
        REQUIRE(l);
        write_values(h, rooms, *l, 0, 150);
        REQUIRE(l->segment_count() >= 2);
    }
    // The first segment as a crash before its room was cut leaves it: zeros after its batches.
    const std::string first = d.path + "/p0/00000000000000000000.log";
    const uint64_t size = file_size(first);
    REQUIRE(::truncate(first.c_str(), static_cast<off_t>(size + (64u << 10))) == 0);
    harness h;
    sl::log::recovered rec;
    std::string why;
    auto l = sl::log::open(*h.ring, d.path + "/p0", o, rec, why);
    REQUIRE(l);
    CHECK(l->end() == 150);
    CHECK(file_size(first) == size);
    const auto vals = read_values(*l, 0);
    REQUIRE(vals.size() == 150);
    CHECK(vals.back() == value_of(149));
}

TEST_CASE("batches wait for a room still being written rather than land where its zeros go")
{
    tmpdir d;
    harness h;
    room_runner rooms;
    rooms.attach(*h.ring);
    sl::log::recovered rec;
    std::string why;
    auto l = sl::log::open(*h.ring, d.path + "/p0", room_options(), rec, why);
    REQUIRE(l);
    // The first room made and taken in; the next one, asked for as the batches near its end, is held.
    write_values(h, rooms, *l, 0, 40);
    REQUIRE(h.ring->rooms == 1);
    rooms.hold = true;
    int i = 40;
    for (; i < 2000 && rooms.jobs.empty(); ++i)
    {
        sl::log::appended out;
        REQUIRE(l->append_copy(batch_of({value_of(i)}), 0, out));
        h.settle(*l);
    }
    REQUIRE(rooms.jobs.size() == 1);
    // Past where the held room begins: those batches wait, the ones before it went.
    for (int k = 0; k < 600; ++k, ++i)
    {
        sl::log::appended out;
        REQUIRE(l->append_copy(batch_of({value_of(i)}), 0, out));
        l->end_of_turn(1700000000000);
        h.loop.poll_completions(0);
    }
    // Time for the ring to write every chain it may, so a batch that went past the room is on the file before its zeros.
    for (int k = 0; k < 300; ++k)
    {
        l->end_of_turn(1700000000000);
        h.loop.poll_completions(0);
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    CHECK(l->high_watermark() < l->end());
    rooms.hold = false;
    rooms.finish();
    h.settle(*l);
    rooms.finish();
    const auto vals = read_values(*l, 0);
    REQUIRE(vals.size() == static_cast<size_t>(i));
    for (int k = 0; k < i; ++k)
        CHECK(vals[static_cast<size_t>(k)] == value_of(k));
}

TEST_CASE("only a log with writes queued is visited at the end of a turn, until its writes are synced")
{
    tmpdir d;
    harness h;
    sl::log::recovered rec;
    std::string why;
    auto a = sl::log::open(*h.ring, d.path + "/a", {}, rec, why);
    auto b = sl::log::open(*h.ring, d.path + "/b", {}, rec, why);
    sl::options iv;
    iv.sync = sl::sync_policy::interval;
    iv.flush_ms = 1000;
    auto c = sl::log::open(*h.ring, d.path + "/c", iv, rec, why);
    REQUIRE(a);
    REQUIRE(b);
    REQUIRE(c);
    // Nothing written: none of them is visited.
    CHECK_FALSE(a->in_turn());
    CHECK_FALSE(b->in_turn());
    CHECK_FALSE(c->in_turn());
    std::string x = batch_of({"x"});
    sl::log::appended out;
    REQUIRE(a->append(x.data(), static_cast<uint32_t>(x.size()), 0, 0, false, nullptr, out));
    CHECK(a->in_turn());
    CHECK_FALSE(b->in_turn());
    // The owner's turn writes and syncs it, and it is visited no more once nothing is left to do.
    for (deadline t; t.left() && a->high_watermark() != a->end();)
    {
        h.ring->end_of_turn(1700000000000);
        h.loop.poll_completions(1);
    }
    CHECK(a->high_watermark() == a->end());
    h.ring->end_of_turn(1700000000000);
    CHECK_FALSE(a->in_turn());
    CHECK_FALSE(b->in_turn());
    // Under interval the written end stays to be synced: visited until its sync is due and done. A first write is
    // synced at once (no sync before it), the second waits out flush_ms after that one.
    std::string y = batch_of({"y"}), z = batch_of({"z"});
    REQUIRE(c->append(y.data(), static_cast<uint32_t>(y.size()), 0, 0, false, nullptr, out));
    for (deadline t; t.left() && c->in_turn();)
    {
        h.ring->end_of_turn(1700000000000);
        h.loop.poll_completions(1);
    }
    CHECK_FALSE(c->in_turn());
    REQUIRE(c->append(z.data(), static_cast<uint32_t>(z.size()), 0, 0, false, nullptr, out));
    // Its write landed first: one the ring's workers took on a loaded machine may take longer than the turns below.
    for (deadline t; t.left() && !c->settled();)
    {
        h.ring->end_of_turn(1700000000000);
        h.loop.poll_completions(1);
    }
    REQUIRE(c->settled());
    for (int i = 0; i < 200; ++i)
    {
        h.ring->end_of_turn(1700000000000);
        h.loop.poll_completions(1);
    }
    CHECK(c->in_turn());
    for (deadline t; t.left() && c->in_turn();)
    {
        h.ring->end_of_turn(1700000002000);
        h.loop.poll_completions(1);
    }
    CHECK_FALSE(c->in_turn());
    // A log let go is forgotten, even while asked for.
    REQUIRE(b->append(x.data(), static_cast<uint32_t>(x.size()), 0, 0, false, nullptr, out));
    CHECK(b->in_turn());
    b.reset();
    h.ring->end_of_turn(1700000000000);
}

namespace
{
std::string g_said;
void said(const char* line, size_t n) { g_said.append(line, n).push_back('\n'); }
}   // namespace

TEST_CASE("a write that fails takes the log offline: its waiters told so, nothing taken after, a line said")
{
    tmpdir d;
    const std::string file = d.path + "/p0/00000000000000000000.log";
    harness h;
    sl::log::recovered rec;
    std::string why;
    auto l = sl::log::open(*h.ring, d.path + "/p0", {}, rec, why);
    REQUIRE(l);
    sl::log::appended out;
    REQUIRE(l->append_copy(batch_of({value_of(0)}), 0, out));
    h.settle(*l);
    // The disk fails under the log: its active segment's descriptor now writes to /dev/full, which takes nothing.
    int seg = -1;
    for (const auto& e : fs::directory_iterator("/proc/self/fd"))
    {
        std::error_code ec;
        if (fs::read_symlink(e.path(), ec) == fs::path(file))
            seg = std::stoi(e.path().filename().string());
    }
    REQUIRE(seg >= 0);
    const int full = ::open("/dev/full", O_WRONLY | O_CLOEXEC);
    REQUIRE(full >= 0);
    REQUIRE(::dup2(full, seg) == seg);
    ::close(full);
    g_said.clear();
    logger::g_tap = said;
    REQUIRE(l->append_copy(batch_of({value_of(1)}), 0, out));
    int answered = -1;
    l->when_durable(out.last + 1, [&](bool ok) { answered = ok; });
    for (int i = 0; i < 200 && answered < 0; ++i)
    {
        l->end_of_turn(1700000000000);
        h.loop.poll_completions(1);
    }
    logger::g_tap = nullptr;
    CHECK(answered == 0);
    CHECK(l->offline());
    CHECK(l->offline_why().find("No space left") != std::string::npos);
    CHECK(g_said.find("is offline") != std::string::npos);
    CHECK(g_said.find(d.path + "/p0") != std::string::npos);
    // Nothing more is taken, and a read says why.
    CHECK_FALSE(l->append_copy(batch_of({value_of(2)}), 0, out));
    sl::span sp;
    CHECK(l->read(0, 1u << 20, sp) == sl::read_status::offline);
}

// The waiters a sync answers at once are called from a vector the thread keeps for the next sync: each is called
// once, in order, round after round, with one, several and none due.
TEST_CASE("waiters answered together are each called once, in order, sync after sync")
{
    tmpdir d;
    harness h;
    sl::log::recovered rec;
    std::string why;
    auto l = sl::log::open(*h.ring, d.path + "/p0", {}, rec, why);
    REQUIRE(l);
    std::vector<int> calls;
    int next = 0;
    for (int batches : {3, 1, 5, 0, 2})
    {
        INFO("round of " << batches);
        const size_t before = calls.size();
        std::vector<int> want;
        for (int i = 0; i < batches; ++i)
        {
            std::string b = batch_of({"v" + std::to_string(next)});
            sl::log::appended out;
            REQUIRE(l->append(b.data(), static_cast<uint32_t>(b.size()), 0, 0, false, nullptr, out));
            const int id = next++;
            want.push_back(id);
            l->when_durable(out.last + 1, [&calls, id](bool ok) { calls.push_back(ok ? id : -1 - id); });
        }
        h.settle(*l);
        CHECK(std::vector<int>(calls.begin() + static_cast<std::ptrdiff_t>(before), calls.end()) == want);
    }
    CHECK(calls.size() == 11);
}
