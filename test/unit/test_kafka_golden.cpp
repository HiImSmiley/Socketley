// test_kafka_golden: the segment log against the files of a real Kafka 4.4.0 broker (§8.4: "Goldene Dateien eines
// echten Kafka 4.4.0 ... Lesen und Schreiben byte-gleich"). test/data/kafka/make_golden.sh made them: one partition,
// 30 batches of 1 to 4 records from an idempotent producer, index.interval.bytes=600, a roll by time at batch 15, one
// gzip batch, one batch stamped below the one before; gen_golden_inc.py embeds them (golden_kafka.inc).
//
// What it would catch:
//   * a start that does not read Kafka's segments, index files or leader-epoch checkpoint as Kafka wrote them
//   * an offset index keyed otherwise than Kafka's (the batch's last offset), entries at other batches, a time index
//     whose entries, or whose last entry at a roll or a clean stop, are not Kafka's -- any byte of .log, .index,
//     .timeindex or leader-epoch-checkpoint the stream writes for the same batches that is not Kafka's
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <algorithm>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

#include <unistd.h>

#include "shared/loop/event_loop.h"
#include "shared/persist/segment_log.h"
#include "shared/persist/segment_log_codec.h"

#include "../data/kafka/golden_kafka.inc"

namespace sl = socketley::seglog;
namespace fs = std::filesystem;

namespace
{

constexpr int64_t T0 = 1700000000000;
constexpr int batches = 30;

struct tmpdir
{
    std::string path;
    tmpdir()
    {
        char t[] = "/tmp/test_kafka_golden.XXXXXX";
        path = ::mkdtemp(t);
    }
    ~tmpdir()
    {
        std::error_code ec;
        fs::remove_all(path, ec);
    }
};

struct harness
{
    event_loop loop{256};
    std::unique_ptr<sl::ring_owner> ring;
    harness()
    {
        REQUIRE(loop.init());
        ring = std::make_unique<sl::ring_owner>(loop);
    }
    void settle(sl::log& l)
    {
        for (int i = 0; i < 5000; ++i)
        {
            l.end_of_turn(T0);
            loop.poll_completions(1);
            if (l.high_watermark() == l.end())
                return;
        }
        FAIL("the log never became durable");
    }
};

std::string golden(const std::string& name)
{
    for (const auto& f : golden_files)
        if (name == f.name)
            return std::string(reinterpret_cast<const char*>(f.bytes), f.size);
    FAIL("no golden file " << name);
    return {};
}

std::vector<std::string> golden_names(const char* ext)
{
    std::vector<std::string> out;
    for (const auto& f : golden_files)
        if (std::string_view(f.name).ends_with(ext))
            out.emplace_back(f.name);
    std::sort(out.begin(), out.end());
    return out;
}

std::string file(const std::string& path)
{
    std::ifstream in(path, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(in), {});
}

// The records make_golden.sh produced, in order: (key, value) of each.
std::vector<std::pair<std::string, std::string>> produced()
{
    std::vector<std::pair<std::string, std::string>> out;
    for (int b = 0; b < batches; ++b)
        for (int i = 0; i < 1 + b % 4; ++i)
            out.emplace_back("key-" + std::to_string(b) + "-" + std::to_string(i),
                             "value-" + std::to_string(b) + "-" + std::to_string(i) + "-" + std::string(40 + 13 * i, 'g'));
    return out;
}

// Every batch of a .log file's bytes.
std::vector<std::string> batches_of(const std::string& bytes)
{
    std::vector<std::string> out;
    size_t at = 0;
    while (at + sl::batch_header <= bytes.size())
    {
        sl::batch_view b;
        const char* why = nullptr;
        REQUIRE(sl::batch_view::parse(bytes.data() + at, bytes.size() - at, b, why));
        out.push_back(bytes.substr(at, b.size()));
        at += b.size();
    }
    REQUIRE(at == bytes.size());
    return out;
}

struct batch_info
{
    int64_t base, last, max_ts;
};

std::vector<batch_info> golden_batches()
{
    std::vector<batch_info> out;
    for (const std::string& name : golden_names(".log"))
        for (const std::string& b : batches_of(golden(name)))
        {
            sl::batch_view v;
            const char* why = nullptr;
            REQUIRE(sl::batch_view::parse(b.data(), b.size(), v, why));
            out.push_back({v.base_offset, v.last_offset(), v.max_ts});
        }
    return out;
}

// Every offset read through the log's indexes is its batch's, and offset_for_time at each batch's timestamp is the
// first batch stamped at or past it.
void reads_right(sl::log& l)
{
    const auto bs = golden_batches();
    for (int64_t off = 0; off < l.end(); ++off)
    {
        sl::span s;
        REQUIRE(l.read(off, 1, s) == sl::read_status::ok);
        REQUIRE(s.len > 0);
        std::string buf(s.len, '\0');
        REQUIRE(::pread(s.fd, buf.data(), s.len, static_cast<off_t>(s.pos)) == static_cast<ssize_t>(s.len));
        sl::batch_view b;
        const char* bad = nullptr;
        REQUIRE(sl::batch_view::parse(buf.data(), buf.size(), b, bad));
        INFO("offset " << off);
        CHECK(b.base_offset <= off);
        CHECK(b.last_offset() >= off);
    }
    for (const batch_info& at : bs)
    {
        int64_t want = l.end();
        for (const batch_info& b : bs)
            if (b.max_ts >= at.max_ts)
            {
                want = b.base;
                break;
            }
        INFO("timestamp " << at.max_ts);
        CHECK(l.offset_for_time(at.max_ts) == want);
    }
}

// A segment's indexes as the stream wrote them before Kafka's rule: an entry for the first batch and then each
// `interval` bytes or more, keyed by the batch's base offset; the newest timestamp kept at the last entry's offset.
std::pair<std::string, std::string> old_form_indexes(const std::string& log_bytes, int64_t base, uint32_t interval)
{
    std::string idx, tidx;
    uint64_t since = 0, pos = 0;
    int64_t max_ts = -1;
    const auto put = [](std::string& out, uint64_t v, int n) {
        for (int i = n - 1; i >= 0; --i)
            out += static_cast<char>((v >> (8 * i)) & 0xff);
    };
    for (const std::string& b : batches_of(log_bytes))
    {
        sl::batch_view v;
        const char* why = nullptr;
        REQUIRE(sl::batch_view::parse(b.data(), b.size(), v, why));
        const auto rel = static_cast<uint32_t>(v.base_offset - base);
        const bool at_interval = idx.empty() || since >= interval;
        if (at_interval)
        {
            put(idx, rel, 4);
            put(idx, pos, 4);
            since = 0;
        }
        since += b.size();
        if (v.max_ts > max_ts)
        {
            max_ts = v.max_ts;
            if (at_interval || tidx.empty())
            {
                put(tidx, static_cast<uint64_t>(v.max_ts), 8);
                put(tidx, rel, 4);
            }
            else
            {
                std::string last_rel = tidx.substr(tidx.size() - 4);
                tidx.resize(tidx.size() - 12);
                put(tidx, static_cast<uint64_t>(v.max_ts), 8);
                tidx += last_rel;
            }
        }
        pos += b.size();
    }
    return {idx, tidx};
}

}   // namespace

TEST_CASE("a start reads Kafka 4.4.0's partition: every batch and record, its indexes, its epochs")
{
    tmpdir d;
    const std::string dir = d.path + "/golden-0";
    fs::create_directories(dir);
    for (const auto& f : golden_files)
    {
        std::ofstream out(dir + "/" + f.name, std::ios::binary);
        out.write(reinterpret_cast<const char*>(f.bytes), static_cast<std::streamsize>(f.size));
    }
    const auto want = produced();
    harness h;
    sl::options o;
    o.index_interval = 600;
    sl::log::recovered rec;
    std::string why;
    auto l = sl::log::open(*h.ring, dir, o, rec, why);
    REQUIRE(l);
    CHECK(rec.torn_bytes == 0);
    CHECK(l->segment_count() == golden_names(".log").size());
    CHECK(l->start() == 0);
    CHECK(l->end() == static_cast<int64_t>(want.size()));
    CHECK(l->latest_epoch() == 0);
    CHECK(l->end_offset_for_epoch(0) == std::pair<int32_t, int64_t>{0, static_cast<int64_t>(want.size())});

    // Every offset read from where the log's index puts it: the record there, whole.
    std::string opened;
    for (int64_t off = 0; off < l->end(); ++off)
    {
        sl::span s;
        REQUIRE(l->read(off, 1, s) == sl::read_status::ok);
        REQUIRE(s.len > 0);
        std::string buf(s.len, '\0');
        REQUIRE(::pread(s.fd, buf.data(), s.len, static_cast<off_t>(s.pos)) == static_cast<ssize_t>(s.len));
        sl::batch_view b;
        const char* bad = nullptr;
        REQUIRE(sl::batch_view::parse(buf.data(), buf.size(), b, bad));
        REQUIRE(b.crc_ok(buf.data()));
        CHECK(b.base_offset <= off);
        CHECK(b.last_offset() >= off);
        bool found = false;
        REQUIRE(sl::for_each_record_opened(buf.data(), b, opened, [&](const sl::record_view& r) {
            if (r.offset != off)
                return;
            found = true;
            CHECK(std::string(r.key) == want[static_cast<size_t>(off)].first);
            CHECK(std::string(r.value) == want[static_cast<size_t>(off)].second);
        }, bad));
        CHECK(found);
    }
    reads_right(*l);
    // By time: the first batch stamped at or past batch 16's time is batch 16.
    int64_t first16 = 0;
    for (int b = 0; b < 16; ++b)
        first16 += 1 + b % 4;
    CHECK(l->offset_for_time(T0 + 16 * 1000 + 7200000) == first16);
}

TEST_CASE("the same batches written by the stream are Kafka's files, byte for byte")
{
    tmpdir d;
    const std::string dir = d.path + "/golden-0";
    {
        harness h;
        sl::options o;
        o.index_interval = 600;
        sl::log::recovered rec;
        std::string why;
        auto l = sl::log::open(*h.ring, dir, o, rec, why);
        REQUIRE(l);
        // Each of Kafka's segments' batches as the leader wrote them, the log rolled where Kafka's rolled.
        const auto logs = golden_names(".log");
        for (size_t k = 0; k < logs.size(); ++k)
        {
            if (k > 0)
                REQUIRE(l->roll(why));
            for (const std::string& b : batches_of(golden(logs[k])))
            {
                sl::log::appended out;
                REQUIRE(l->append_as_is(b, T0, out));
            }
            h.settle(*l);
        }
        l->close_clean();
    }
    for (const char* ext : {".log", ".index", ".timeindex"})
        for (const std::string& name : golden_names(ext))
        {
            INFO(name);
            CHECK(file(dir + "/" + name) == golden(name));
        }
    CHECK(file(dir + "/leader-epoch-checkpoint") == golden("leader-epoch-checkpoint"));
}

TEST_CASE("a data directory with the stream's old indexes (keyed by a batch's base offset) reads right, the files kept")
{
    tmpdir d;
    const std::string dir = d.path + "/golden-0";
    fs::create_directories(dir);
    std::vector<std::pair<std::string, std::string>> old;
    for (const std::string& name : golden_names(".log"))
    {
        const std::string bytes = golden(name);
        const int64_t base = std::stoll(name.substr(0, 20));
        const auto [idx, tidx] = old_form_indexes(bytes, base, 600);
        const std::string stem = dir + "/" + name.substr(0, 20);
        std::ofstream(stem + ".log", std::ios::binary) << bytes;
        std::ofstream(stem + ".index", std::ios::binary) << idx;
        std::ofstream(stem + ".timeindex", std::ios::binary) << tidx;
        old.emplace_back(stem + ".index", idx);
        old.emplace_back(stem + ".timeindex", tidx);
    }
    std::ofstream(dir + "/leader-epoch-checkpoint", std::ios::binary) << golden("leader-epoch-checkpoint");
    // As a clean stop of the old code left it: its mark and its recovery point at the end.
    std::ofstream(dir + "/.clean", std::ios::binary) << "";
    std::ofstream(dir + "/recovery-point-offset-checkpoint", std::ios::binary) << "0\n1\n" << golden_batches().back().last + 1 << "\n";
    harness h;
    sl::options o;
    o.index_interval = 600;
    sl::log::recovered rec;
    std::string why;
    auto l = sl::log::open(*h.ring, dir, o, rec, why);
    REQUIRE(l);
    CHECK(rec.torn_bytes == 0);
    CHECK(l->end() == golden_batches().back().last + 1);
    // The sealed segment's old files taken as they are, not rebuilt.
    const auto logs = golden_names(".log");
    for (size_t k = 0; k + 1 < logs.size(); ++k)
        for (const auto& [path, bytes] : old)
            if (path.find(logs[k].substr(0, 20)) != std::string::npos)
            {
                INFO(path);
                CHECK(file(path) == bytes);
            }
    reads_right(*l);
}
