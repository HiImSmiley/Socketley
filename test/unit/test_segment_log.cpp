#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

#include <fcntl.h>
#include <unistd.h>

#include "shared/loop/event_loop.h"
#include "shared/persist/segment_log.h"

namespace sl = socketley::seglog;
namespace fs = std::filesystem;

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
        for (int i = 0; i < 5000; ++i)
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
        sl::log::appended out;
        REQUIRE(l->append_copy(batch_of({"old" + std::to_string(i)}, 1000), 0, out));
        h.settle(*l);
    }
    const size_t segs = l->segment_count();
    REQUIRE(segs > 2);
    l->retain(1000 + 500);
    CHECK(l->segment_count() == segs);
    l->retain(1000 + 5000);
    CHECK(l->segment_count() == 1);
    CHECK(l->start() > 0);
    CHECK(l->end() == 12);
    sl::span s;
    CHECK(l->read(0, 100, s) == sl::read_status::out_of_range);
    CHECK(!read_values(*l, l->start()).empty());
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
    auto plan = l->plan_compaction(1700000000000, 86400000);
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
