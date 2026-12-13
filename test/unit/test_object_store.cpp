#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <algorithm>

#include "runtime/storage/body_reader.h"
#include "runtime/storage/object_format.h"
#include "shared/storage/mtime_text.h"
#include "runtime/storage/object_store.h"
#include "runtime/storage/s3_names.h"
#include "runtime/storage/s3_xml.h"
#include "runtime/storage/sse.h"
#include "shared/loop/event_loop.h"
#include "shared/loop/file_io.h"
#include "shared/loop/hash_pool.h"
#include "shared/persist/page_cache.h"
#include "shared/util/base64.h"

#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <memory>
#include <sstream>
#include <string>
#include <tuple>
#include <vector>

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

// The object store on a real ring and a real directory: what a PUT leaves on
// disk, what a listing says, and what a start makes of whatever a crash left.

namespace stdfs = std::filesystem;
using namespace socketley;
using namespace socketley::storage;

namespace {

struct tmpdir
{
    std::string path;

    tmpdir()
    {
        char tmpl[] = "/tmp/socketley-objstore-XXXXXX";
        path = ::mkdtemp(tmpl);
    }
    ~tmpdir()
    {
        std::error_code ec;
        stdfs::remove_all(path, ec);
    }
};

// One store on one ring, as a runtime holds them, and a way to run the ring
// until something is true.
struct rig : io_handler
{
    // The largest body kept as a segment log record by the rigs made while it is set; files_only sets it to none.
    static inline uint64_t        seg_max{64u << 10};
    event_loop                    loop{256};
    std::unique_ptr<file_io>      io;
    // Declared between the ring and the store, as a runtime holds it.
    std::unique_ptr<hash_pool>    pool;
    std::unique_ptr<object_store> store;
    recovery_report               report;
    // Puts go as S3's PutObject sends them, free to take a pooled file.
    bool                          plain{false};

    explicit rig(const std::string& dir, uint64_t compact_floor = 4096, uint64_t max_bytes = 0,
                 unsigned hash_threads = 0, uint32_t shard = 0, uint32_t nshards = 1, size_t changes_kept = 0)
    {
        REQUIRE(loop.init());
        io = std::make_unique<file_io>(loop, this);
        if (hash_threads)
        {
            pool = std::make_unique<hash_pool>(hash_threads);
            REQUIRE(pool->attach(*io));
        }
        store_options o;
        o.dir           = dir;
        o.compact_floor = compact_floor;
        o.max_bytes     = max_bytes;
        o.shard         = shard;
        o.nshards       = nshards;
        o.seg_max       = seg_max;
        if (changes_kept)
            o.changes_kept = changes_kept;
        store = std::make_unique<object_store>(loop, *io, o);
        if (pool)
            store->set_hash_pool(pool.get());
        std::string err;
        const bool ok = store->open(err, &report);
        INFO(err);
        REQUIRE(ok);
    }

    void on_cqe(struct io_uring_cqe* cqe) override
    {
        auto* req = static_cast<io_request*>(io_uring_cqe_get_data(cqe));
        if (req && file_io::owns_type(req->type))
            io->on_cqe(cqe);
    }

    bool until(const std::function<bool()>& done, int budget_ms = 10000)
    {
        for (int i = 0; i < budget_ms && !done(); ++i)
        {
            loop.poll_completions(1);
            // The end of a turn, where the runtime syncs what the segment logs took in it.
            store->on_loop_turn();
        }
        return done();
    }

    st make_bucket(const std::string& name)
    {
        st got = st::io_error;
        bool fired = false;
        store->create_bucket(name, {}, [&](st s) { got = s; fired = true; });
        REQUIRE(until([&] { return fired; }));
        return got;
    }

    st drop_bucket(const std::string& name)
    {
        st got = st::io_error;
        bool fired = false;
        store->delete_bucket(name, [&](st s) { got = s; fired = true; });
        REQUIRE(until([&] { return fired; }));
        return got;
    }

    // A whole body through the streaming path, in pieces of `piece` bytes.
    put_result put(const std::string& bucket, const std::string& key, const std::string& body,
                   object_meta meta = {}, size_t piece = 100000, const md5_t* expect = nullptr)
    {
        st why = st::ok;
        auto op = store->begin_put(bucket, key, std::move(meta), body.size(), true, why, plain);
        if (!op)
            return {why, {}};
        size_t off = 0;
        while (off < body.size() && !op->failed())
        {
            const size_t want = std::min(piece, body.size() - off);
            const size_t took = op->append(body.data() + off, want);
            off += took;
            if (took == 0)
            {
                bool ready = false;
                op->on_ready([&] { ready = true; });
                if (!until([&] { return ready || op->failed(); }))
                    return {st::io_error, {}};
            }
        }
        put_result out;
        bool fired = false;
        op->finish(expect, [&](put_result r) { out = std::move(r); fired = true; });
        REQUIRE(until([&] { return fired; }));
        return out;
    }

    // The bytes of an object as a reader gets them, read through the header.
    st get(const std::string& bucket, const std::string& key, std::string& body, object_meta* meta = nullptr)
    {
        open_result r;
        bool fired = false;
        store->open_object(bucket, key, 0, [&](open_result o) { r = std::move(o); fired = true; });
        REQUIRE(until([&] { return fired; }));
        if (r.status != st::ok)
            return r.status;
        body.assign(r.meta.size, '\0');
        size_t got = 0;
        while (got < body.size())
        {
            const ssize_t n = ::pread(r.fd, body.data() + got, body.size() - got,
                                      static_cast<off_t>(r.data_off + got));
            if (n <= 0)
                break;
            got += static_cast<size_t>(n);
        }
        ::close(r.fd);
        body.resize(got);
        if (meta)
            *meta = r.meta;
        return st::ok;
    }

    st del(const std::string& bucket, const std::string& key, bool* existed = nullptr)
    {
        st got = st::io_error;
        bool fired = false;
        store->remove(bucket, key, [&](st s, bool e) { got = s; if (existed) *existed = e; fired = true; });
        REQUIRE(until([&] { return fired; }));
        return got;
    }

    st move(const std::string& bucket, const std::string& from, const std::string& to, bool replace = false)
    {
        st got = st::io_error;
        bool fired = false;
        store->move(bucket, from, to, replace, {}, [&](st s) { got = s; fired = true; });
        REQUIRE(until([&] { return fired; }));
        return got;
    }

    st tag(const std::string& bucket, const std::string& key, const std::string& tags)
    {
        st got = st::io_error;
        bool fired = false;
        store->set_tags(bucket, key, tags, [&](st s) { got = s; fired = true; });
        REQUIRE(until([&] { return fired; }));
        return got;
    }

    // A bucket document changed as shard 0 changes one with no siblings: staged, then committed.
    void set_doc(bucket_doc kind, const std::string& bucket, const std::string& xml)
    {
        bool staged = false, committed = false;
        store->stage_doc(kind, bucket, xml, [&](st s) { CHECK(s == st::ok); staged = true; });
        REQUIRE(until([&] { return staged; }));
        store->commit_doc(kind, bucket, xml, [&](bool visible, st s)
        {
            CHECK(visible);
            CHECK(s == st::ok);
            committed = true;
        });
        REQUIRE(until([&] { return committed; }));
    }

    // Runs the ring until it owes the store nothing but the pool's standing read, since a loaded disk outruns any fixed number of turns.
    void settle()
    {
        const size_t standing = pool ? 1 : 0;
        REQUIRE(until([&] { return io->inflight() <= standing; }, 60000));
    }

    // Gone as a killed process goes, with no marker, so the next rig on the directory may open while this one is in scope.
    void crash()
    {
        store->close(false);
    }
};

// For a test about bodies in files of their own (the pool, its crashes, the page cache): every body gets one.
struct files_only
{
    uint64_t was = rig::seg_max;
    files_only() { rig::seg_max = 0; }
    ~files_only() { rig::seg_max = was; }
};

std::string pattern(size_t n, unsigned seed = 1)
{
    std::string s(n, '\0');
    uint64_t x = 0x9E3779B97F4A7C15ull * (seed + 1);
    for (size_t i = 0; i < n; ++i)
    {
        x ^= x << 13; x ^= x >> 7; x ^= x << 17;
        s[i] = static_cast<char>(x);
    }
    return s;
}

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

std::string journal_path(const std::string& dir, const std::string& bucket)
{
    return dir + "/" + bucket + "/index.0";
}

std::string data_path(const std::string& dir, const std::string& bucket, const std::string& key)
{
    return dir + "/" + bucket + "/data/" + object_rel_path(key);
}

size_t count_pool_files(const std::string& dir, const std::string& bucket)
{
    std::error_code ec;
    size_t n = 0;
    for (const auto& e : stdfs::directory_iterator(dir + "/" + bucket + "/pool", ec))
        n += e.is_regular_file() ? 1 : 0;
    return n;
}

}   // namespace

template <>
struct test_access<object_store>
{
    // Whether the bucket's log is durable to its end, so a compaction plan takes every sealed segment.
    static bool durable(object_store& s, const std::string& bucket)
    {
        object_store::bucket* b = s.find_bucket(bucket);
        return b && b->seg && b->seg->high_watermark() >= b->seg->end();
    }
    static void roll(object_store& s, const std::string& bucket)
    {
        object_store::bucket* b = s.find_bucket(bucket);
        REQUIRE(b);
        REQUIRE(b->seg);
        std::string why;
        REQUIRE(b->seg->roll(why));
    }
    // A compaction of the bucket's log run and applied at once, with the descriptors it replaced closed at once.
    static void compact_now(object_store& s, const std::string& bucket)
    {
        object_store::bucket* b = s.find_bucket(bucket);
        REQUIRE(b);
        const int64_t now = static_cast<int64_t>(::time(nullptr)) * 1000;
        auto c = b->seg->plan_compaction(now, 0);
        REQUIRE(c);
        c->run();
        REQUIRE(c->ok);
        REQUIRE(b->seg->apply_compaction(*c, now));
        ++b->seg_gen;
        b->seg->reap_doomed(INT64_MAX);
    }
};

TEST_CASE("a meta's encoded length is counted as encode_meta writes it")
{
    object_meta m;
    m.size = 7;
    m.content_type = "application/octet-stream";
    for (size_t n = 0; n < 300; n += 7)
    {
        INFO(n);
        m.extra = {{"x-amz-meta-v", std::string(n, 'v')}, {std::string(n % 40, 'k'), "x"}};
        for (checksum_algo a : {checksum_algo::none, checksum_algo::crc32, checksum_algo::sha256})
        {
            object_meta c = m;
            if (a != checksum_algo::none)
                set_checksum(c, a, std::string(a == checksum_algo::sha256 ? 32 : 4, 'z'));
            const std::string key(n % 97, 'p');
            std::string body;
            encode_meta(body, key, c);
            CHECK(encoded_meta_len(key, c) == body.size());
            CHECK(object_header_len(key, c) == encode_object_header(key, c).size());
        }
    }
}

TEST_CASE("a meta's extra entries are shared by a copy and copied when one changes")
{
    object_meta a;
    a.extra = {{"x-amz-meta-one", std::string(40, '1')}, {"x-amz-meta-two", "2"}};
    object_meta b = a;
    CHECK(b.extra == a.extra);
    b.extra[0].second = "changed";
    CHECK(a.extra[0].second == std::string(40, '1'));
    object_meta c = a;
    c.extra.erase(c.extra.begin());
    CHECK(a.extra.size() == 2);
    CHECK(c.extra.size() == 1);
    object_meta d = a;
    erase_if(d.extra, [](const auto& e) { return e.first == "x-amz-meta-two"; });
    CHECK(a.extra.size() == 2);
    CHECK(d.extra.size() == 1);
    object_meta e;
    e = a;
    e.extra.push_back({"x-amz-meta-three", "3"});
    for (auto& [k, v] : e.extra.edit())
        v += "!";
    CHECK(a.extra.size() == 2);
    CHECK(a.extra[1].second == "2");
    CHECK(e.extra[1].second == "2!");
    a = object_meta{};
    CHECK(b.extra.size() == 2);
    CHECK(b.extra[1].second == "2");
}

TEST_CASE("a header written with its fields carried is the header written, read and given the slot")
{
    decoded_header::fs_fields fs;
    fs.file_id = 0x1122334455667788ull;
    fs.has_attrs = true;
    fs.attrs = 0x20;
    for (const uint64_t size : {uint64_t{4096}, uint64_t{1} << 30})
        for (const bool locked : {false, true})
        {
            INFO(size << " " << locked);
            object_meta m;
            m.size = size;
            m.md5 = md5_of("x");
            m.extra.emplace_back("x-amz-meta-mtime", "1700000000.5");
            set_tags_extra(m, std::string("k\0v\0", 4));
            if (locked)
                set_legal_hold_extra(m, "ON");
            const size_t min_len = size > 4096 ? wide_header_len("d/f.bin", m) : 0;
            std::string want = encode_object_header("d/f.bin", m, min_len);
            const decoded_header d = decode_object_header(want);
            REQUIRE(d.status == header_status::ok);
            uint64_t at = 0;
            const std::string slot = encode_fs_slot(d, fs, at);
            REQUIRE_FALSE(slot.empty());
            want.replace(at, slot.size(), slot);
            bool carried = false;
            const std::string got = encode_object_header_carrying("d/f.bin", m, encode_fs_part(fs), carried, min_len);
            CHECK(carried);
            CHECK(got == want);
            const decoded_header back = decode_object_header(got);
            CHECK(back.fs.file_id == fs.file_id);
            CHECK(back.wide == (size > 4096));
        }
}

TEST_CASE("an object header round-trips and refuses a flipped bit")
{
    object_meta m;
    m.size     = 12345;
    m.mtime_ms = 1700000000123;
    m.md5      = md5_of("hello");
    m.content_type = "text/plain";
    m.extra = {{"x-amz-meta-a", "1"}, {"cache-control", "no-cache"}};

    const std::string h = encode_object_header("a/b/c", m);
    CHECK(h.size() % object_header_align == 0);
    CHECK(h.size() == object_header_len("a/b/c", m));

    const decoded_header d = decode_object_header(h);
    REQUIRE(d.status == header_status::ok);
    CHECK(d.key == "a/b/c");
    CHECK(d.meta == m);
    CHECK(d.header_len == h.size());

    std::string bad = h;
    bad[30] ^= 1;
    CHECK(decode_object_header(bad).status == header_status::bad);
    CHECK(decode_object_header(h.substr(0, 10)).status == header_status::need_more);
    CHECK(decode_object_header(std::string(4096, '\0')).status == header_status::bad);
}

TEST_CASE("a journal record decodes whole, torn and corrupt")
{
    object_meta m;
    m.size = 7;
    m.md5  = md5_of("x");
    std::string rec;
    encode_put_record(rec, "k", m);
    encode_delete_record(rec, "k", 99);

    decoded_record a = decode_journal_record(rec);
    REQUIRE(a.status == record_status::ok);
    CHECK(a.rec.type == record_type::put);
    CHECK(a.rec.key == "k");
    CHECK(a.rec.meta == m);
    decoded_record b = decode_journal_record(std::string_view(rec).substr(a.consumed));
    REQUIRE(b.status == record_status::ok);
    CHECK(b.rec.type == record_type::del);
    CHECK(b.rec.mtime_ms == 99);

    CHECK(decode_journal_record(std::string_view(rec).substr(0, a.consumed - 3)).status == record_status::torn);
    std::string flipped = rec;
    flipped[12] ^= 0x40;
    CHECK(decode_journal_record(flipped).status == record_status::corrupt);
}

TEST_CASE("a checksum is held as raw bytes and written as the extra entry headers and journals always had")
{
    auto sum = [](checksum_algo a, std::string_view data)
    {
        checksum_stream s(a);
        s.update(data.data(), data.size());
        return s.peek_b64();
    };
    object_meta base;
    base.size     = 5;
    base.mtime_ms = 1700000000123;
    base.md5      = md5_of("hello");
    base.content_type = "text/plain";
    base.extra = {{"x-amz-meta-a", "1"}, {"cache-control", "no-cache"}};
    auto record_of = [](const object_meta& m)
    {
        std::string rec;
        encode_put_record(rec, "k", m);
        return rec;
    };
    auto decoded = [](std::string_view rec)
    {
        decoded_record d = decode_journal_record(rec);
        REQUIRE(d.status == record_status::ok);
        return d.rec.meta;
    };

    for (checksum_algo a : {checksum_algo::crc32, checksum_algo::crc32c, checksum_algo::crc64nvme,
                            checksum_algo::sha1, checksum_algo::sha256})
    {
        INFO(checksum_name(a));
        for (const std::string& value : {sum(a, "hello"), sum(a, "hello") + "-3", sum(a, "hello") + "-10000"})
        {
            INFO(value);
            // What an earlier build wrote: the checksum an extra entry, anywhere among the others.
            object_meta old = base;
            old.extra.insert(old.extra.begin() + 1, {std::string(checksum_header(a)), value});
            const object_meta back = decoded(record_of(old));
            CHECK(back.checksum.algo == a);
            CHECK(back.checksum.b64() == value);
            CHECK(back.checksum.type() == (value.find('-') != std::string::npos ? "COMPOSITE" : "FULL_OBJECT"));
            CHECK(back.extra == base.extra);
            CHECK(checksum_algo_of(back) == a);

            // What this build writes is that encoding with the entry last, which an earlier build reads as it wrote.
            object_meta last = base;
            last.extra.emplace_back(std::string(checksum_header(a)), value);
            CHECK(record_of(back) == record_of(last));
            CHECK(encode_object_header("k", back) == encode_object_header("k", last));
            const decoded_header h = decode_object_header(encode_object_header("k", back));
            REQUIRE(h.status == header_status::ok);
            CHECK(h.meta == back);

            // Room reserved before the value is known is the room the value takes.
            object_meta reserved = base;
            reserve_checksum(reserved, a, back.checksum.composite);
            CHECK(record_of(reserved).size() == record_of(back).size());
            CHECK(checksum_meta_bytes(back) == checksum_header(a).size() + value.size());
        }
    }

    // A value no build of the store writes is kept as it was, byte for byte, and never taken for the checksum.
    const std::vector<std::pair<std::string, std::string>> odd = {
        {"x-amz-checksum-crc64nvme", std::string(12, 'A')},
        {"x-amz-checksum-sha256", "Zm9v-3"},
        {"x-amz-checksum-crc32", "AAAAAA==-03"},
        {"x-amz-checksum-crc32", "AAAAAA==-"},
        {"x-amz-checksum-crc32", "AAAAAA==-70000"},
        {"x-amz-checksum-crc32", "AAAAAB=="},
        {"x-amz-checksum-md5", "AAAAAA=="},
    };
    for (const auto& e : odd)
    {
        INFO(e.first << ": " << e.second);
        object_meta m = base;
        m.extra.push_back(e);
        const object_meta back = decoded(record_of(m));
        CHECK(!back.checksum);
        CHECK(back.extra == m.extra);
        CHECK(record_of(back) == record_of(m));
    }

    // Only the first value is the checksum, and a second stays an entry.
    object_meta two = base;
    two.extra.emplace_back("x-amz-checksum-crc32", sum(checksum_algo::crc32, "a"));
    two.extra.emplace_back("x-amz-checksum-sha1", sum(checksum_algo::sha1, "a"));
    const object_meta back = decoded(record_of(two));
    CHECK(back.checksum.algo == checksum_algo::crc32);
    REQUIRE(back.extra.size() == 3);
    CHECK(back.extra.back().first == "x-amz-checksum-sha1");

    // With its content type shared, an index entry holds the widest raw value in 16 bytes more than before checksums.
    CHECK(sizeof(object_meta) <= 112);
}

TEST_CASE("objects share one copy of a content type, up to a bound past which each keeps its own")
{
    object_meta a, b;
    a.content_type = std::string("text/x-shared");
    b.content_type = "text/x-shared";
    CHECK(a.content_type == "text/x-shared");
    CHECK(&a.content_type.str() == &b.content_type.str());
    CHECK(a == b);
    a.content_type = "";
    CHECK(a.content_type.empty());
    CHECK(a.content_type == "");

    // Past the bound a type is still what it was set to, held by the object alone.
    std::vector<object_meta> many(1000);
    for (size_t i = 0; i < many.size(); ++i)
        many[i].content_type = "type/" + std::to_string(i);
    for (size_t i = 0; i < many.size(); ++i)
        CHECK(many[i].content_type == "type/" + std::to_string(i));
    object_meta c, d;
    c.content_type = "type/after-the-bound";
    d.content_type = "type/after-the-bound";
    CHECK(c.content_type == d.content_type);
    CHECK(&c.content_type.str() != &d.content_type.str());
    // A type longer than any shared one is kept whole.
    c.content_type = std::string(300, 'z');
    CHECK(c.content_type.size() == 300);
    // One shared before the bound is still shared.
    d.content_type = "text/x-shared";
    CHECK(&d.content_type.str() == &b.content_type.str());
}

TEST_CASE("part sizes are one number when all but the last agree, and a list that does not add up is trusted for nothing")
{
    CHECK(encode_part_sizes({}).empty());
    CHECK(encode_part_sizes({7}) == "7");
    CHECK(encode_part_sizes({5, 5, 5, 2}) == "5");
    CHECK(encode_part_sizes({5, 5, 9}) == "5");
    CHECK(encode_part_sizes({6, 5, 7, 1}) == "6,5,7,1");
    CHECK(encode_part_sizes(std::vector<uint64_t>(1000, 5242880 + 1) ).size() == 7);
    std::vector<uint64_t> varied;
    for (uint64_t i = 0; i < 1000; ++i)
        varied.push_back(5242880 + i);
    CHECK(encode_part_sizes(varied).empty());

    auto with = [](uint64_t size, uint32_t parts, std::string sizes)
    {
        object_meta m;
        m.size  = size;
        m.parts = parts;
        if (!sizes.empty())
            m.extra.emplace_back(std::string(part_sizes_extra), std::move(sizes));
        return m;
    };
    uint64_t first = 0, len = 0;
    auto at = [&](const object_meta& m, uint32_t n)
    {
        const part_status s = part_range(m, n, first, len);
        return std::pair(s, std::pair(first, len));
    };
    using r = std::pair<part_status, std::pair<uint64_t, uint64_t>>;

    // A single-part object, and a multipart one of one part, are their own part 1.
    CHECK(at(with(10, 0, ""), 1) == r{part_status::ok, {0, 10}});
    CHECK(part_range(with(10, 0, ""), 2, first, len) == part_status::out_of_range);
    CHECK(at(with(10, 1, ""), 1) == r{part_status::ok, {0, 10}});
    CHECK(part_range(with(10, 3, ""), 0, first, len) == part_status::out_of_range);

    const object_meta uniform = with(23, 3, "10");
    CHECK(at(uniform, 1) == r{part_status::ok, {0, 10}});
    CHECK(at(uniform, 2) == r{part_status::ok, {10, 10}});
    CHECK(at(uniform, 3) == r{part_status::ok, {20, 3}});
    CHECK(part_range(uniform, 4, first, len) == part_status::out_of_range);
    // A last part larger than the others is still described by the one size.
    CHECK(at(with(29, 3, "10"), 3) == r{part_status::ok, {20, 9}});

    const object_meta list = with(19, 4, "6,5,7,1");
    CHECK(at(list, 1) == r{part_status::ok, {0, 6}});
    CHECK(at(list, 3) == r{part_status::ok, {11, 7}});
    CHECK(at(list, 4) == r{part_status::ok, {18, 1}});

    // What a header could say and the object not bear out is unknown, never a guess.
    CHECK(part_range(with(10, 3, ""), 2, first, len) == part_status::unknown);
    CHECK(part_range(with(19, 3, "10"), 1, first, len) == part_status::unknown);
    CHECK(part_range(with(19, 3, "0"), 1, first, len) == part_status::unknown);
    CHECK(part_range(with(19, 3, "x"), 1, first, len) == part_status::unknown);
    CHECK(part_range(with(20, 4, "6,5,7,1"), 1, first, len) == part_status::unknown);
    CHECK(part_range(with(19, 3, "6,5,7,1"), 1, first, len) == part_status::unknown);
    CHECK(part_range(with(19, 4, "6,5,,8"), 1, first, len) == part_status::unknown);
    CHECK(part_range(with(19, 4, "6,5,7,1,"), 1, first, len) == part_status::unknown);
}

TEST_CASE("tag slots in a header's padding take changes in turn, and a torn one leaves the one before")
{
    object_meta m;
    m.size     = 99;
    m.mtime_ms = 1700000000000;
    m.md5      = md5_of("x");
    m.content_type = "text/plain";
    set_tags_extra(m, std::string("a\0" "1\0", 4));
    std::string h = encode_object_header("key", m);

    decoded_header d = decode_object_header(h);
    REQUIRE(d.status == header_status::ok);
    CHECK(d.tag_slot == -1);
    CHECK(d.meta == m);

    // Each change goes to the slot the last one did not use, with the next number.
    const std::string sets[] = {std::string("b\0" "2\0", 4), std::string("c\0" "3\0", 4), std::string()};
    std::vector<uint64_t> where;
    for (const std::string& t : sets)
    {
        uint64_t at = 0;
        const std::string slot = encode_tag_slot(d, t, at);
        REQUIRE_FALSE(slot.empty());
        CHECK(at % 512 == 0);
        CHECK(at + slot.size() <= object_header_align);
        h.replace(at, slot.size(), slot);
        where.push_back(at);
        d = decode_object_header(h);
        REQUIRE(d.status == header_status::ok);
        CHECK(tags_of(d.meta) == t);
        object_meta want = m;
        set_tags_extra(want, t);
        CHECK(d.meta == want);
    }
    CHECK(where[0] != where[1]);
    CHECK(where[0] == where[2]);
    CHECK(d.tag_seq == 3);

    // The newest slot torn: the one before it is the truth again.
    h[where[2] + 10] ^= 0x10;
    d = decode_object_header(h);
    REQUIRE(d.status == header_status::ok);
    CHECK(tags_of(d.meta) == sets[1]);
    CHECK(d.tag_seq == 2);
    // And a header read short of its slots is the header as it was written.
    CHECK(tags_of(decode_object_header(std::string_view(h).substr(0, 300)).meta) == std::string("a\0" "1\0", 4));

    uint64_t at = 0;
    CHECK(encode_tag_slot(d, std::string(4000, 'v'), at).empty());
    object_meta fat = m;
    fat.extra.emplace_back("x-amz-meta-big", std::string(3500, 'm'));
    CHECK(encode_tag_slot(decode_object_header(encode_object_header("key", fat)), "t", at).empty());
}

TEST_CASE("a rename slot gives the header its new key, and every later slot keeps it and fields it does not know")
{
    object_meta m;
    m.size     = 5;
    m.mtime_ms = 1700000000000;
    m.md5      = md5_of("hello");
    set_tags_extra(m, std::string("a\0" "1\0", 4));
    std::string h = encode_object_header("old/name.txt", m);
    decoded_header d = decode_object_header(h);
    REQUIRE(d.status == header_status::ok);
    CHECK(d.slot_kind == 0);
    CHECK(d.moved_from.empty());

    uint64_t at = 0;
    std::string slot = encode_rename_slot(d, "new/name.txt", "old/name.txt", at);
    REQUIRE_FALSE(slot.empty());
    CHECK(slot.substr(0, 8) == std::string_view("SKLTAG\x04\x00", 8));
    h.replace(at, slot.size(), slot);
    d = decode_object_header(h);
    REQUIRE(d.status == header_status::ok);
    CHECK(d.key == "new/name.txt");
    CHECK(d.moved_from == "old/name.txt");
    CHECK(d.slot_kind == 4);
    CHECK(d.meta == m);

    // A tag change after it is a slot of the same kind: the key, the old name and the tags all hold.
    slot = encode_tag_slot(d, std::string("b\0" "2\0", 4), at);
    REQUIRE_FALSE(slot.empty());
    CHECK(slot.substr(0, 8) == std::string_view("SKLTAG\x04\x00", 8));
    h.replace(at, slot.size(), slot);
    d = decode_object_header(h);
    CHECK(d.key == "new/name.txt");
    CHECK(d.moved_from == "old/name.txt");
    CHECK(tags_of(d.meta) == std::string("b\0" "2\0", 4));

    // The rename finished: the old name goes and the key stays.
    slot = encode_rename_slot(d, "new/name.txt", {}, at);
    h.replace(at, slot.size(), slot);
    d = decode_object_header(h);
    CHECK(d.key == "new/name.txt");
    CHECK(d.moved_from.empty());
    // Torn, the slot before is the truth again, the rename still in flight.
    h[at + 30] ^= 0x01;
    d = decode_object_header(h);
    CHECK(d.key == "new/name.txt");
    CHECK(d.moved_from == "old/name.txt");

    // A later kind with a field this version does not know: read for what it knows, and written back whole.
    std::string later = h;
    {
        decoded_header base = decode_object_header(encode_object_header("k", m));
        std::string fields;
        fields.push_back(1);
        fields.append(std::string("\x05\0\0\0", 4)).append("k-new");
        fields.push_back(9);
        fields.append(std::string("\x03\0\0\0", 4)).append("xyz");
        base.slot_fields = fields;
        base.slot_kind   = 7;
        later = encode_object_header("k", m);
        slot  = encode_tag_slot(base, std::string("c\0" "3\0", 4), at);
        REQUIRE_FALSE(slot.empty());
        CHECK(slot[6] == 7);
        later.replace(at, slot.size(), slot);
    }
    d = decode_object_header(later);
    REQUIRE(d.status == header_status::ok);
    CHECK(d.slot_kind == 7);
    CHECK(d.key == "k-new");
    CHECK(tags_of(d.meta) == std::string("c\0" "3\0", 4));
    slot = encode_tag_slot(d, std::string("e\0" "5\0", 4), at);
    later.replace(at, slot.size(), slot);
    d = decode_object_header(later);
    CHECK(d.slot_kind == 7);
    CHECK(d.key == "k-new");
    CHECK(d.slot_fields.find("xyz") != std::string::npos);
    // A rename of it keeps the unknown field too.
    slot = encode_rename_slot(d, "k-newer", {}, at);
    later.replace(at, slot.size(), slot);
    d = decode_object_header(later);
    CHECK(d.key == "k-newer");
    CHECK(d.slot_kind == 7);
    CHECK(d.slot_fields.find("xyz") != std::string::npos);

    // A field list cut short is no slot at all, and the one before it holds.
    std::string bad = later;
    {
        decoded_header base = decode_object_header(encode_object_header("k", m));
        base.slot_kind   = 4;
        base.slot_fields = std::string("\x01\x09\0\0\0abc", 8);
        bad = encode_object_header("k", m);
        slot = encode_tag_slot(base, std::string_view{}, at);
        REQUIRE_FALSE(slot.empty());
        bad.replace(at, slot.size(), slot);
    }
    d = decode_object_header(bad);
    REQUIRE(d.status == header_status::ok);
    CHECK(d.tag_slot == -1);
    CHECK(d.key == "k");

    // No room for the slot, no rename slot.
    object_meta fat = m;
    fat.extra.emplace_back("x-amz-meta-big", std::string(3500, 'm'));
    CHECK(encode_rename_slot(decode_object_header(encode_object_header("key", fat)), "other", "key", at).empty());
}

TEST_CASE("files being uploaded through a drive are listed with with_uploads, an object of the key wins, S3's listing has none")
{
    tmpdir d;
    rig r(d.path);
    REQUIRE(r.make_bucket("bkt") == st::ok);
    REQUIRE(r.put("bkt", "a.txt", "aaa").status == st::ok);
    REQUIRE(r.put("bkt", "dir/x.txt", "x").status == st::ok);
    object_meta m;
    m.size = 64;
    m.mtime_ms = 1700000000000;
    r.store->begin_upload("bkt", "c.txt", m);
    r.store->begin_upload("bkt", "a.txt", m);          // an upload of a key that has an object: the object is listed
    r.store->begin_upload("bkt", "up/y.bin", m);       // rolled up into a folder of its own
    r.store->begin_upload("bkt", "dir/z.bin", m);      // and into one the index has too
    r.store->update_upload("bkt", "c.txt", 4096, 1700000001000);
    const auto names = [&](bool with, const std::string& delim, size_t max = 1000, const std::string& resume = {})
    {
        list_query q;
        q.delimiter = delim;
        q.with_uploads = with;
        q.max_keys = max;
        if (!resume.empty())
        {
            q.resume_at = resume;
            q.has_resume = true;
        }
        list_page p;
        REQUIRE(r.store->list("bkt", q, p) == st::ok);
        std::string out;
        for (const auto& o : p.objects)
            out += o.key + "=" + std::to_string(o.meta.size) + " ";
        for (const auto& x : p.prefixes)
            out += x + " ";
        if (p.truncated)
            out += "| " + p.resume_at;
        return out;
    };
    CHECK(names(false, "") == "a.txt=3 dir/x.txt=1 ");
    CHECK(names(true, "") == "a.txt=3 c.txt=4096 dir/x.txt=1 dir/z.bin=64 up/y.bin=64 ");
    CHECK(names(true, "/") == "a.txt=3 c.txt=4096 dir/ up/ ");
    CHECK(names(true, "", 2) == "a.txt=3 c.txt=4096 | dir/x.txt");
    CHECK(names(true, "", 1000, "dir/x.txt") == "dir/x.txt=1 dir/z.bin=64 up/y.bin=64 ");
    REQUIRE(r.store->find_upload("bkt", "c.txt"));
    CHECK(r.store->find_upload("bkt", "c.txt")->size == 4096);
    r.store->end_upload("bkt", "c.txt");
    r.store->end_upload("bkt", "up/y.bin");
    CHECK_FALSE(r.store->find_upload("bkt", "c.txt"));
    CHECK(names(true, "/") == "a.txt=3 dir/ ");
}

TEST_CASE("event_loop::after_batch runs once the turn's completions are handled, and at once outside a turn")
{
    tmpdir d;
    rig r(d.path);
    bool now = false;
    r.loop.after_batch([&now]() { now = true; });
    CHECK(now);

    // Three opens whose completions each ask for a callback: none runs while a completion is handled, each runs
    // before the turn ends, and one asked for from a callback runs in that turn too.
    std::vector<std::string> order;
    int done = 0;
    for (int i = 0; i < 3; ++i)
        REQUIRE(r.io->openat(AT_FDCWD, "/dev/null", O_RDONLY | O_CLOEXEC, 0, [&, i](int64_t fd)
        {
            if (fd >= 0)
                ::close(static_cast<int>(fd));
            order.push_back("done " + std::to_string(i));
            ++done;
            r.loop.after_batch([&, i]()
            {
                order.push_back("after " + std::to_string(i));
                if (i == 0)
                    r.loop.after_batch([&]() { order.push_back("nested"); });
            });
            CHECK(order.back() == "done " + std::to_string(i));
        }));
    REQUIRE(r.until([&]() { return done == 3; }));
    // Every callback asked for ran, once, after the completion that asked for it.
    for (int i = 0; i < 3; ++i)
    {
        const auto at_done  = std::find(order.begin(), order.end(), "done " + std::to_string(i));
        const auto at_after = std::find(order.begin(), order.end(), "after " + std::to_string(i));
        REQUIRE(at_done != order.end());
        REQUIRE(at_after != order.end());
        CHECK(at_done < at_after);
        CHECK(std::count(order.begin(), order.end(), "after " + std::to_string(i)) == 1);
    }
    CHECK(std::count(order.begin(), order.end(), "nested") == 1);
    CHECK(std::find(order.begin(), order.end(), "nested") > std::find(order.begin(), order.end(), "after 0"));
}

TEST_CASE("user metadata in a slot: it is the object's, every later slot keeps it, a header written again drops it")
{
    object_meta m;
    m.size     = 5;
    m.mtime_ms = 1700000000000;
    m.md5      = md5_of("hello");
    m.extra.emplace_back("x-amz-meta-mtime", "1700000000.5");
    m.extra.emplace_back("x-amz-meta-owner", "ann");
    set_tags_extra(m, std::string("a\0" "1\0", 4));
    const std::string written = encode_object_header("dir/f.txt", m);
    std::string h = written;
    decoded_header d = decode_object_header(h);
    REQUIRE(d.status == header_status::ok);

    // A drive's mtime changed, and an entry gone: the slot is of kind 5 and the header's own entries give way to it.
    object_meta want = d.meta;
    erase_if(want.extra, [](const auto& e) { return e.first.starts_with("x-amz-meta-"); });
    want.extra.emplace_back("x-amz-meta-mtime", "1800000000.25");
    uint64_t at = 0;
    std::string slot = encode_meta_slot(d, want, at);
    REQUIRE_FALSE(slot.empty());
    CHECK(slot.substr(0, 8) == std::string_view("SKLTAG\x05\x00", 8));
    CHECK(at % 512 == 0);
    CHECK(at + slot.size() <= object_header_align);
    h.replace(at, slot.size(), slot);
    // Only the slot's sectors changed; the header's own fields and everything after the first 4 KiB are as written.
    CHECK(h.size() == written.size());
    CHECK(h.substr(0, d.meta_end) == written.substr(0, d.meta_end));
    d = decode_object_header(h);
    REQUIRE(d.status == header_status::ok);
    CHECK(d.slot_kind == 5);
    const auto meta_of = [](const object_meta& o, std::string_view n) {
        for (const auto& [k, v] : o.extra)
            if (k == n)
                return v;
        return std::string("(none)");
    };
    CHECK(meta_of(d.meta, "x-amz-meta-mtime") == "1800000000.25");
    CHECK(meta_of(d.meta, "x-amz-meta-owner") == "(none)");
    CHECK(tags_of(d.meta) == std::string("a\0" "1\0", 4));
    CHECK(same_version(d.meta, m));

    // A tag change, a rename and the fs part after it keep the user metadata, and the slot's kind.
    slot = encode_tag_slot(d, std::string("b\0" "2\0", 4), at);
    h.replace(at, slot.size(), slot);
    d = decode_object_header(h);
    CHECK(d.slot_kind == 5);
    CHECK(tags_of(d.meta) == std::string("b\0" "2\0", 4));
    CHECK(meta_of(d.meta, "x-amz-meta-mtime") == "1800000000.25");
    slot = encode_rename_slot(d, "dir/g.txt", {}, at);
    h.replace(at, slot.size(), slot);
    d = decode_object_header(h);
    CHECK(d.key == "dir/g.txt");
    CHECK(meta_of(d.meta, "x-amz-meta-mtime") == "1800000000.25");
    decoded_header::fs_fields fs;
    set_fs_time_ns(fs, time_accessed, 1800000000123456789);
    slot = encode_fs_slot(d, fs, at);
    h.replace(at, slot.size(), slot);
    d = decode_object_header(h);
    // Kept as a FILETIME: to the 100 ns.
    CHECK(fs_time_ns(d.fs, time_accessed) == 1800000000123456700);
    CHECK(meta_of(d.meta, "x-amz-meta-mtime") == "1800000000.25");
    CHECK(d.slot_kind == 5);

    // Torn, the slot before holds: the rename, with the slot's mtime.
    h[at + 30] ^= 0x01;
    d = decode_object_header(h);
    CHECK(d.key == "dir/g.txt");
    CHECK(fs_time_ns(d.fs, time_accessed) == 0);
    CHECK(meta_of(d.meta, "x-amz-meta-mtime") == "1800000000.25");

    // A header written again carries the entries in its own fields: the field is not carried into its slot.
    const std::string carry = slot_fields_to_carry(d);
    CHECK(carry.find("x-amz-meta-") == std::string::npos);
    bool carried = false;
    const decoded_header again = decode_object_header(encode_object_header_carrying(d.key, d.meta, carry, carried));
    REQUIRE(again.status == header_status::ok);
    CHECK(carried);
    CHECK(meta_of(again.meta, "x-amz-meta-mtime") == "1800000000.25");
    CHECK(meta_of(again.meta, "x-amz-meta-owner") == "(none)");

    // An object written before, with a slot of kind 4 and no such field, reads as it did: its own entries.
    std::string old = written;
    decoded_header od = decode_object_header(old);
    slot = encode_rename_slot(od, "dir/f.txt", {}, at);
    CHECK(slot.substr(0, 8) == std::string_view("SKLTAG\x04\x00", 8));
    old.replace(at, slot.size(), slot);
    od = decode_object_header(old);
    REQUIRE(od.status == header_status::ok);
    CHECK(od.slot_kind == 4);
    CHECK(meta_of(od.meta, "x-amz-meta-mtime") == "1700000000.5");
    CHECK(meta_of(od.meta, "x-amz-meta-owner") == "ann");
    CHECK(od.meta == m);

    // Entries past the slot's room: no slot, and the change writes the header again.
    object_meta fat = want;
    fat.extra.emplace_back("x-amz-meta-big", std::string(2500, 'm'));
    CHECK(encode_meta_slot(decode_object_header(written), fat, at).empty());
}

TEST_CASE("wide slots: a large object's slots past the first 4 KiB hold 2 KB of metadata and ten tags; an older reader sees the header as written")
{
    object_meta m;
    m.size     = 1ull << 30;
    m.mtime_ms = 1700000000000;
    m.md5      = md5_of("big");
    m.extra.emplace_back("x-amz-meta-mtime", "1700000000.000000000");
    const auto meta_of = [](const object_meta& o, std::string_view n) {
        for (const auto& [k, v] : o.extra)
            if (k == n)
                return v;
        return std::string("(none)");
    };

    // Reserved, the header has them; the marker is the format's and never in the meta a caller gets.
    const size_t wlen = wide_header_len("big.bin", m);
    CHECK(wlen == 4096 + 2 * wide_slot_room);
    const std::string written = encode_object_header("big.bin", m, wlen);
    REQUIRE(written.size() == wlen);
    decoded_header d = decode_object_header(written);
    REQUIRE(d.status == header_status::ok);
    CHECK(d.wide);
    CHECK(d.meta == m);
    CHECK(meta_of(d.meta, "x-socketley-slots") == "(none)");

    // 2 KB of user metadata, the most S3 takes, and ten tags of the longest: one slot, past the first 4 KiB.
    object_meta want = d.meta;
    erase_if(want.extra, [](const auto& e) { return e.first.starts_with("x-amz-meta-"); });
    want.extra.emplace_back("x-amz-meta-mtime", "1800000000.000000000");
    want.extra.emplace_back("x-amz-meta-big", std::string(max_user_meta_bytes - 25 - 3, 'b'));
    CHECK(user_meta_bytes(want) == max_user_meta_bytes);
    std::string tags;
    for (int i = 0; i < 10; ++i)
    {
        tags.append(127, static_cast<char>('a' + i));
        tags.push_back('\0');
        tags.append(256, 'v');
        tags.push_back('\0');
    }
    set_tags_extra(want, tags);
    uint64_t at = 0;
    std::string slot = encode_meta_slot(d, want, at);
    REQUIRE_FALSE(slot.empty());
    CHECK(at >= object_header_align);
    CHECK(at + slot.size() <= wlen);
    std::string h = written;
    h.replace(at, slot.size(), slot);
    // The first 4 KiB are as written: an older reader's slots are found there or nowhere.
    CHECK(h.substr(0, object_header_align) == written.substr(0, object_header_align));
    d = decode_object_header(h);
    REQUIRE(d.status == header_status::ok);
    CHECK(meta_of(d.meta, "x-amz-meta-mtime") == "1800000000.000000000");
    CHECK(meta_of(d.meta, "x-amz-meta-big").size() == max_user_meta_bytes - 28);
    slot = encode_tag_slot(d, tags, at);
    REQUIRE_FALSE(slot.empty());
    h.replace(at, slot.size(), slot);
    d = decode_object_header(h);
    CHECK(tags_of(d.meta) == tags);
    CHECK(meta_of(d.meta, "x-amz-meta-big").size() == max_user_meta_bytes - 28);

    // As a reader older than wide slots reads it: no slot, the metadata of the time it was written.
    const decoded_header old = decode_object_header(h, false);
    REQUIRE(old.status == header_status::ok);
    CHECK(old.tag_slot == -1);
    CHECK(meta_of(old.meta, "x-amz-meta-mtime") == "1700000000.000000000");
    CHECK(meta_of(old.meta, "x-amz-meta-big") == "(none)");
    CHECK(old.meta.size == m.size);
    CHECK(old.meta.md5 == m.md5);

    // Read short of its slots, the header is to be read whole, never given as it was written.
    const decoded_header part = decode_object_header(std::string_view(h).substr(0, object_header_align));
    CHECK(part.status == header_status::need_more);
    CHECK(part.need == wlen);

    // No room reserved, or a small object: the slots of the first 4 KiB, as before.
    CHECK_FALSE(decode_object_header(encode_object_header("big.bin", m)).wide);
    CHECK_FALSE(decode_object_header(encode_object_header("big.bin", m, object_header_align)).wide);
    object_meta small = m;
    small.size = (1u << 20) - 1;
    const decoded_header sd = decode_object_header(encode_object_header("s.bin", small, wlen));
    CHECK_FALSE(sd.wide);
    CHECK(sd.header_len == wlen);
}

TEST_CASE("a file's times set together: the fs part and the write time in one slot, the streams kept")
{
    // Four FILETIMEs and which are set: 1601 (0) a time like any other, the access time left.
    socketley::fs::time_set t;
    t.with(socketley::fs::time_created, 0)
        .with(socketley::fs::time_changed, 3)
        .with(socketley::fs::time_written, 300000000000000000);
    socketley::fs::time_set back;
    REQUIRE(decode_times_change(times_change_value(t), back));
    CHECK(back.set == (socketley::fs::time_created | socketley::fs::time_changed | socketley::fs::time_written));
    CHECK((back.created_ft == 0 && back.changed_ft == 3 && back.written_ft == 300000000000000000));
    t.written_sub = 42;
    REQUIRE(decode_times_change(times_change_value(t), back));
    CHECK(back.written_sub == 42);
    CHECK_FALSE(decode_times_change("short", back));
    // From a node of a cluster from before: four ns since 1970, 0 for one left.
    std::string old;
    for (const int64_t ns : {int64_t{1000}, int64_t{0}, int64_t{-500}, int64_t{1700000000000000000}})
        old.append(reinterpret_cast<const char*>(&ns), 8);
    REQUIRE(decode_times_change(old, back));
    CHECK(back.set == (socketley::fs::time_created | socketley::fs::time_changed | socketley::fs::time_written));
    CHECK(back.created_ft == filetime_1970 + 10);
    CHECK(back.changed_ft == filetime_1970 - 5);
    CHECK(back.written_ft == filetime_1970 + 17000000000000000);
    CHECK(back.written_sub == 0);

    object_meta m;
    m.size     = 5;
    m.mtime_ms = 1700000000000;
    m.md5      = md5_of("hello");
    m.extra.emplace_back("x-amz-meta-owner", "ann");
    std::string h = encode_object_header("f.txt", m);
    decoded_header d = decode_object_header(h);
    REQUIRE(d.status == header_status::ok);
    // A stream and a time in the fs part first, as a client left them.
    decoded_header::fs_fields fs;
    set_fs_time_ns(fs, time_created, 1500000000000000000);
    fs.streams.emplace_back("Zone.Identifier", "[ZoneTransfer]");
    uint64_t at = 0;
    std::string slot = encode_fs_slot(d, fs, at);
    REQUIRE_FALSE(slot.empty());
    h.replace(at, slot.size(), slot);
    d = decode_object_header(h);
    REQUIRE(d.slot_kind == 4);

    // The access time into the fs part and the write time as x-amz-meta-mtime, one slot of kind 5.
    decoded_header::fs_fields now = d.fs;
    set_fs_time_ns(now, time_accessed, 1800000000000000000);
    object_meta want = d.meta;
    want.extra.emplace_back("x-amz-meta-mtime", "1800000000.000000000");
    slot = encode_fs_meta_slot(d, now, want, true, at);
    REQUIRE_FALSE(slot.empty());
    CHECK(slot.substr(0, 8) == std::string_view("SKLTAG\x05\x00", 8));
    h.replace(at, slot.size(), slot);
    d = decode_object_header(h);
    REQUIRE(d.status == header_status::ok);
    CHECK(fs_time_ns(d.fs, time_accessed) == 1800000000000000000);
    CHECK(fs_time_ns(d.fs, time_created) == 1500000000000000000);
    REQUIRE(d.fs.streams.size() == 1);
    CHECK(d.fs.streams[0].second == "[ZoneTransfer]");
    const auto meta_of = [](const object_meta& o, std::string_view n) {
        for (const auto& [k, v] : o.extra)
            if (k == n)
                return v;
        return std::string("(none)");
    };
    CHECK(meta_of(d.meta, "x-amz-meta-mtime") == "1800000000.000000000");
    CHECK(meta_of(d.meta, "x-amz-meta-owner") == "ann");

    // The access time alone after it: the slot's user metadata stays as it was.
    set_fs_time_ns(now, time_accessed, 1900000000000000000);
    slot = encode_fs_meta_slot(d, now, d.meta, false, at);
    h.replace(at, slot.size(), slot);
    d = decode_object_header(h);
    CHECK(fs_time_ns(d.fs, time_accessed) == 1900000000000000000);
    CHECK(meta_of(d.meta, "x-amz-meta-mtime") == "1800000000.000000000");
    CHECK(d.slot_kind == 5);

    // And on a header with no user metadata in its slot, times alone keep the slot of kind 4, its entries its own.
    decoded_header plain = decode_object_header(encode_object_header("f.txt", m));
    slot = encode_fs_meta_slot(plain, now, plain.meta, false, at);
    CHECK(slot.substr(0, 8) == std::string_view("SKLTAG\x04\x00", 8));
}

TEST_CASE("the fs part of a slot: every field round trips, a torn sector keeps the other, a rename keeps it")
{
    object_meta m;
    m.size     = 5;
    m.mtime_ms = 1700000000000;
    m.md5      = md5_of("hello");
    std::string h = encode_object_header("dir/f.txt", m);
    decoded_header d = decode_object_header(h);
    REQUIRE(d.status == header_status::ok);
    decoded_header::fs_fields fs;
    fs.file_id = 0x1122334455667788ull;
    fs.has_attrs = true;
    fs.attrs = 0x22;
    set_fs_time_ns(fs, time_created, 1600000000123456789);
    set_fs_time_ns(fs, time_accessed, 1600000001000000000);
    set_fs_time_ns(fs, time_changed, 1600000002000000000);
    fs.has_posix = true;
    fs.mode = 0100640;
    fs.uid = 1000;
    fs.gid = 100;
    fs.link = "rel:../other.txt";
    fs.streams = {{"Zone.Identifier", "[ZoneTransfer]\r\nZoneId=3\r\n"}, {"AFP_AfpInfo", std::string(60, '\x01')}};

    // The part alone, as a header change carries it, and back.
    decoded_header::fs_fields back;
    REQUIRE(decode_fs_part(encode_fs_part(fs), back));
    CHECK(back.file_id == fs.file_id);
    CHECK(back.attrs == fs.attrs);
    CHECK(fs_time_ns(back, time_created) == fs_time_ns(fs, time_created));
    CHECK(fs_time_ns(back, time_accessed) == fs_time_ns(fs, time_accessed));
    CHECK(fs_time_ns(back, time_changed) == fs_time_ns(fs, time_changed));
    CHECK((back.has_posix && back.mode == fs.mode && back.uid == fs.uid && back.gid == fs.gid));
    CHECK(back.link == fs.link);
    CHECK(back.streams == fs.streams);
    CHECK_FALSE(decode_fs_part(std::string("\x03\x07\0\0\0abc", 8), back));

    // In the slot: the key and the tags kept beside it.
    uint64_t at = 0;
    std::string slot = encode_fs_slot(d, fs, at);
    REQUIRE_FALSE(slot.empty());
    h.replace(at, slot.size(), slot);
    d = decode_object_header(h);
    REQUIRE(d.status == header_status::ok);
    CHECK(d.key == "dir/f.txt");
    CHECK(d.fs.file_id == fs.file_id);
    CHECK(d.fs.attrs == fs.attrs);
    CHECK(d.fs.link == fs.link);
    CHECK(d.fs.streams == fs.streams);
    // The object's bytes, ETag and time are the same; its meta gains the file id the slot names.
    CHECK(d.meta.size == m.size);
    CHECK(d.meta.md5 == m.md5);
    CHECK(d.meta.mtime_ms == m.mtime_ms);

    // A second write of the slot goes to the other sector; tearing it leaves the first.
    decoded_header::fs_fields fs2 = fs;
    fs2.attrs = 0x01;
    slot = encode_fs_slot(d, fs2, at);
    REQUIRE_FALSE(slot.empty());
    const uint64_t second = at;
    h.replace(at, slot.size(), slot);
    CHECK(decode_object_header(h).fs.attrs == 0x01);
    h[second + 40] ^= 0x10;
    CHECK(decode_object_header(h).fs.attrs == 0x22);

    // A rename carries it.
    d = decode_object_header(h);
    slot = encode_rename_slot(d, "dir/g.txt", "dir/f.txt", at);
    REQUIRE_FALSE(slot.empty());
    h.replace(at, slot.size(), slot);
    d = decode_object_header(h);
    CHECK(d.key == "dir/g.txt");
    CHECK(d.fs.file_id == fs.file_id);
    CHECK(d.fs.streams == fs.streams);

    // Too large for the slot: no slot, not a cut one.
    decoded_header::fs_fields fat = fs;
    fat.streams.push_back({"big", std::string(4000, 'b')});
    CHECK(encode_fs_slot(d, fat, at).empty());
}

namespace
{

// One field of a slot as the format lays it: the tag, a u32 length, the bytes.
void put_old_field(std::string& out, uint8_t tag, std::string_view v)
{
    out.push_back(static_cast<char>(tag));
    const uint32_t n = static_cast<uint32_t>(v.size());
    out.append(reinterpret_cast<const char*>(&n), 4);
    out.append(v);
}

bool slot_has_field(std::string_view fields, uint8_t want)
{
    while (fields.size() >= 5)
    {
        const uint8_t tag = static_cast<uint8_t>(fields[0]);
        uint32_t n;
        std::memcpy(&n, fields.data() + 1, 4);
        if (tag == want)
            return true;
        if (fields.size() < 5 + size_t{n})
            return false;
        fields.remove_prefix(5 + n);
    }
    return false;
}

}   // namespace

TEST_CASE("the times of an object written before filetimes: read from the old field, written again as FILETIMEs")
{
    object_meta m;
    m.size     = 5;
    m.mtime_ms = 1700000000000;
    m.md5      = md5_of("hello");
    std::string h = encode_object_header("old.txt", m);
    decoded_header d = decode_object_header(h);
    REQUIRE(d.status == header_status::ok);

    // A slot as a version before filetimes wrote it: the times field alone, ns since 1970, 0 for none -- a creation
    // time, no access time, a change time in 1969.
    const int64_t old_ns[3] = {1600000000123456789, 0, -1000000000};
    std::string old_fields;
    put_old_field(old_fields, 3, std::string("\x88\x77\x66\x55\x44\x33\x22\x11", 8));
    put_old_field(old_fields, 5, std::string_view(reinterpret_cast<const char*>(old_ns), 24));
    d.slot_fields = old_fields;
    uint64_t at = 0;
    std::string slot = encode_rename_slot(d, "old.txt", {}, at);
    REQUIRE_FALSE(slot.empty());
    h.replace(at, slot.size(), slot);
    d = decode_object_header(h);
    REQUIRE(d.status == header_status::ok);
    CHECK(d.fs.file_id == 0x1122334455667788ull);
    CHECK(d.fs.times_set == (time_created | time_changed));
    CHECK(d.fs.created_ft == filetime_1970 + 16000000001234567);
    CHECK(d.fs.changed_ft == filetime_1970 - 10000000);
    CHECK(fs_time_ns(d.fs, time_created) == 1600000000123456700);
    CHECK(fs_time_ns(d.fs, time_accessed) == 0);
    CHECK(fs_time_ns(d.fs, time_changed) == -1000000000);

    // Written again: filetimes, and the old field beside it, which still reads as it did.
    decoded_header::fs_fields fs = d.fs;
    slot = encode_fs_slot(d, fs, at);
    REQUIRE_FALSE(slot.empty());
    h.replace(at, slot.size(), slot);
    d = decode_object_header(h);
    CHECK(slot_has_field(d.slot_fields, static_cast<uint8_t>(slot_field::filetimes)));
    CHECK(slot_has_field(d.slot_fields, static_cast<uint8_t>(slot_field::times)));
    CHECK(d.fs.times_set == fs.times_set);
    CHECK(d.fs.created_ft == fs.created_ft);
    CHECK(d.fs.changed_ft == fs.changed_ft);

    // Times the old field cannot hold: 1601 itself (FILETIME 0, a time and not none) and one past 2262. They are
    // filetimes alone, kept to the 100 ns; a reader of ns sees none for either, both outside its 64 bits.
    fs = d.fs;
    fs.created_ft = 0;
    fs.accessed_ft = 300000000000000000;
    fs.times_set = time_created | time_accessed;
    slot = encode_fs_slot(d, fs, at);
    REQUIRE_FALSE(slot.empty());
    h.replace(at, slot.size(), slot);
    d = decode_object_header(h);
    CHECK(slot_has_field(d.slot_fields, static_cast<uint8_t>(slot_field::filetimes)));
    CHECK_FALSE(slot_has_field(d.slot_fields, static_cast<uint8_t>(slot_field::times)));
    CHECK(d.fs.times_set == (time_created | time_accessed));
    CHECK(d.fs.created_ft == 0);
    CHECK(d.fs.accessed_ft == 300000000000000000);
    CHECK(fs_time_ns(d.fs, time_created) == 0);
    CHECK(fs_time_ns(d.fs, time_accessed) == 0);

    // ns either side of 1970 to FILETIME and back, to the 100 ns below.
    CHECK(filetime_of_ns(0) == filetime_1970);
    CHECK(filetime_of_ns(-1) == filetime_1970 - 1);
    CHECK(filetime_of_ns(199) == filetime_1970 + 1);
    int64_t ns = 7;
    CHECK(ns_of_filetime(filetime_1970 - 1, ns));
    CHECK(ns == -100);
    CHECK_FALSE(ns_of_filetime(300000000000000000, ns));
}

TEST_CASE("a tag change keeps the object's bytes, ETag and time, and its file alone brings it back after a crash")
{
    tmpdir d;
    const std::string small(std::string("env\0" "prod\0", 9));
    // Ten tags of 128-byte keys and 256-byte values outgrow every slot, so the object is written again.
    std::string big;
    for (int i = 0; i < 10; ++i)
        big.append(127, 'k').append(1, char('0' + i)).append(1, '\0').append(256, 'v').append(1, '\0');
    object_meta first;
    {
        rig r(d.path);
        REQUIRE(r.make_bucket("bkt") == st::ok);
        object_meta m;
        m.content_type = "text/plain";
        m.extra = {{"x-amz-meta-who", "me"}};
        REQUIRE(r.put("bkt", "small", pattern(10000)).status == st::ok);
        REQUIRE(r.put("bkt", "big", pattern(3u << 20, 2), m).status == st::ok);
        first = *r.store->find("bkt", "big");

        CHECK(r.tag("bkt", "small", small) == st::ok);
        CHECK(r.store->totals().tag_writes == 1);
        CHECK(r.tag("bkt", "big", big) == st::ok);
        CHECK(r.store->totals().tag_rewrites == 1);
        CHECK(r.tag("bkt", "nothing", small) == st::no_such_key);
        CHECK(r.tag("nobkt", "small", small) == st::no_such_bucket);

        std::string body;
        object_meta read;
        REQUIRE(r.get("bkt", "big", body, &read) == st::ok);
        CHECK(body == pattern(3u << 20, 2));
        CHECK(read == *r.store->find("bkt", "big"));
        CHECK(tags_of(read) == big);
        CHECK(read.etag() == first.etag());
        CHECK(read.mtime_ms == first.mtime_ms);
        REQUIRE(r.get("bkt", "small", body, &read) == st::ok);
        CHECK(body == pattern(10000));
        CHECK(tags_of(read) == small);
        CHECK(stdfs::is_empty(d.path + "/bkt/tmp"));

        // A header that holds a big set has no room for slots, and the one written for a small set has.
        CHECK(r.tag("bkt", "big", std::string("x\0" "y\0", 4)) == st::ok);
        CHECK(r.store->totals().tag_rewrites == 2);
        CHECK(r.tag("bkt", "big", small) == st::ok);
        CHECK(r.store->totals().tag_writes == 2);
        CHECK(r.store->totals().tag_rewrites == 2);
        r.settle();
    }
    // A crash with the journal gone: only the object files say what the tags are.
    stdfs::remove(journal_path(d.path, "bkt"));
    rig again(d.path);
    CHECK_FALSE(again.report.clean_start);
    REQUIRE(again.store->find("bkt", "big") != nullptr);
    CHECK(tags_of(*again.store->find("bkt", "big")) == small);
    CHECK(again.store->find("bkt", "big")->etag() == first.etag());
    CHECK(again.store->find("bkt", "big")->mtime_ms == first.mtime_ms);
    CHECK(tags_of(*again.store->find("bkt", "small")) == small);

    // Removing them is a change like any other.
    CHECK(again.tag("bkt", "small", "") == st::ok);
    std::string body;
    object_meta read;
    REQUIRE(again.get("bkt", "small", body, &read) == st::ok);
    CHECK(tags_of(read).empty());
    CHECK(body == pattern(10000));
}

TEST_CASE("bucket names follow the S3 rules")
{
    CHECK(valid_bucket_name("my-bucket.1"));
    CHECK_FALSE(valid_bucket_name("ab"));
    CHECK_FALSE(valid_bucket_name("UPPER"));
    CHECK_FALSE(valid_bucket_name("-lead"));
    CHECK_FALSE(valid_bucket_name("trail-"));
    CHECK_FALSE(valid_bucket_name("a..b"));
    CHECK_FALSE(valid_bucket_name("192.168.0.1"));
    CHECK_FALSE(valid_bucket_name("xn--foo"));
    CHECK_FALSE(valid_bucket_name(std::string(64, 'a')));
    CHECK_FALSE(valid_bucket_name("under_score"));
}

TEST_CASE("buckets are created, listed, and refused when they exist or hold objects")
{
    tmpdir d;
    rig r(d.path);
    CHECK(r.make_bucket("alpha") == st::ok);
    CHECK(r.make_bucket("alpha") == st::bucket_exists);
    CHECK(r.make_bucket("Bad_Name") == st::invalid_bucket_name);
    CHECK(r.make_bucket("beta") == st::ok);

    const auto bs = r.store->buckets();
    REQUIRE(bs.size() == 2);
    CHECK(bs[0].name == "alpha");
    CHECK(bs[1].name == "beta");
    CHECK(bs[0].created_ms > 1600000000000);

    CHECK(r.put("alpha", "k", "v").status == st::ok);
    CHECK(r.drop_bucket("alpha") == st::bucket_not_empty);
    CHECK(r.drop_bucket("nothere") == st::no_such_bucket);
    CHECK(r.drop_bucket("beta") == st::ok);
    CHECK_FALSE(r.store->has_bucket("beta"));
    CHECK(r.make_bucket("beta") == st::ok);
    CHECK(r.put("nothere", "k", "v").status == st::no_such_bucket);
}

TEST_CASE("creates of a bucket that is being made are answered as the first is, not refused as busy")
{
    tmpdir d;
    rig r(d.path);
    std::vector<st> got;
    for (int i = 0; i < 3; ++i)
        r.store->create_bucket("mail", {}, [&](st s) { got.push_back(s); });
    REQUIRE(r.until([&] { return got.size() == 3; }));
    CHECK(got[0] == st::ok);
    CHECK(got[1] == st::bucket_exists);
    CHECK(got[2] == st::bucket_exists);
    CHECK(r.store->has_bucket("mail"));
    CHECK_FALSE(r.store->working());
    // One made after them is refused as there already, at once.
    CHECK(r.make_bucket("mail") == st::bucket_exists);
}

TEST_CASE("a put is readable back byte for byte, with its etag, and overwrites in place")
{
    tmpdir d;
    rig r(d.path);
    REQUIRE(r.make_bucket("bkt") == st::ok);

    object_meta m;
    m.content_type = "application/x-test";
    m.extra = {{"x-amz-meta-owner", "me"}, {"content-disposition", "attachment"}};
    const std::string body = pattern(300000);
    const put_result p = r.put("bkt", "dir/one.bin", body, m);
    REQUIRE(p.status == st::ok);
    CHECK(p.meta.etag() == hex(md5_of(body)));
    CHECK(p.meta.size == body.size());

    std::string got;
    object_meta gm;
    REQUIRE(r.get("bkt", "dir/one.bin", got, &gm) == st::ok);
    CHECK(got == body);
    CHECK(gm.content_type == "application/x-test");
    CHECK(gm.extra == m.extra);
    CHECK(gm.md5 == md5_of(body));

    const object_meta* head = r.store->find("bkt", "dir/one.bin");
    REQUIRE(head != nullptr);
    CHECK(*head == gm);

    // The file is where the hash says, and self-describing.
    const std::string path = data_path(d.path, "bkt", "dir/one.bin");
    REQUIRE(stdfs::exists(path));
    const decoded_header h = decode_object_header(slurp(path).substr(0, 8192));
    REQUIRE(h.status == header_status::ok);
    CHECK(h.key == "dir/one.bin");
    CHECK(stdfs::file_size(path) == h.header_len + body.size());

    const std::string second = pattern(50, 7);
    REQUIRE(r.put("bkt", "dir/one.bin", second).status == st::ok);
    REQUIRE(r.get("bkt", "dir/one.bin", got) == st::ok);
    CHECK(got == second);
    CHECK(r.store->totals().objects == 1);
    CHECK(r.store->totals().bytes == second.size());
}

TEST_CASE("sizes at every edge of the staging buffers survive a round trip")
{
    tmpdir d;
    rig r(d.path);
    REQUIRE(r.make_bucket("bkt") == st::ok);

    // Empty, one byte, around a page, and either side of the one-megabyte
    // buffer -- where the second buffer and the separate header write begin.
    for (size_t n : {size_t{0}, size_t{1}, size_t{4095}, size_t{4096}, size_t{4097},
                     size_t{(1u << 20) - 1}, size_t{1u << 20}, size_t{(1u << 20) + 1},
                     size_t{3u << 20}, size_t{(3u << 20) + 17}})
    {
        const std::string key = "k" + std::to_string(n);
        const std::string body = pattern(n, static_cast<unsigned>(n));
        // Pieces that do not divide the buffer, so a piece straddles two.
        const put_result p = r.put("bkt", key, body, {}, 333333);
        REQUIRE(p.status == st::ok);
        std::string got;
        REQUIRE(r.get("bkt", key, got) == st::ok);
        CHECK(got.size() == body.size());
        CHECK(got == body);
        CHECK(p.meta.md5 == md5_of(body));
    }
}

TEST_CASE("a body that fails its digest is not stored and leaves no temporary file")
{
    tmpdir d;
    rig r(d.path);
    REQUIRE(r.make_bucket("bkt") == st::ok);
    REQUIRE(r.put("bkt", "k", "first").status == st::ok);

    const md5_t wrong = md5_of("something else");
    const put_result p = r.put("bkt", "k", "second", {}, 100, &wrong);
    CHECK(p.status == st::bad_digest);
    r.settle();

    std::string got;
    REQUIRE(r.get("bkt", "k", got) == st::ok);
    CHECK(got == "first");
    CHECK(stdfs::is_empty(d.path + "/bkt/tmp"));

    const md5_t right = md5_of("second");
    CHECK(r.put("bkt", "k", "second", {}, 100, &right).status == st::ok);
}

TEST_CASE("a body shorter or longer than its declared size is not stored and leaves no temporary file")
{
    tmpdir d;
    rig r(d.path);
    REQUIRE(r.make_bucket("bkt") == st::ok);
    REQUIRE(r.put("bkt", "k", "first").status == st::ok);

    for (const std::string body : {"short", "much too long"})
    {
        st why = st::ok;
        auto op = r.store->begin_put("bkt", "k", {}, 8, true, why);
        REQUIRE(op);
        op->append(body.data(), body.size());
        put_result p;
        bool fired = false;
        op->finish(nullptr, [&](put_result res) { p = std::move(res); fired = true; });
        REQUIRE(r.until([&] { return fired; }));
        CHECK(p.status == st::io_error);
        r.settle();

        std::string got;
        REQUIRE(r.get("bkt", "k", got) == st::ok);
        CHECK(got == "first");
        CHECK(stdfs::is_empty(d.path + "/bkt/tmp"));
    }
}

namespace {

// How many of [off, off + len) of `fd`'s pages are in the page cache.
size_t resident_pages(int fd, uint64_t off, uint64_t len)
{
    const long page = ::sysconf(_SC_PAGESIZE);
    const uint64_t start = off / page * page;
    const size_t span = static_cast<size_t>(off + len - start);
    void* m = ::mmap(nullptr, span, PROT_READ, MAP_SHARED, fd, static_cast<off_t>(start));
    REQUIRE(m != MAP_FAILED);
    std::vector<unsigned char> in((span + page - 1) / page);
    REQUIRE(::mincore(m, span, in.data()) == 0);
    ::munmap(m, span);
    return static_cast<size_t>(std::count_if(in.begin(), in.end(), [](unsigned char c) { return c & 1; }));
}

}   // namespace

TEST_CASE("a body of a MiB or more is written past the page cache, a small one stays in it")
{
    files_only f;
    // A stored object is seldom read again soon, and 4 GiB of uploads left in the cache push out what is read.
    tmpdir d;
    rig r(d.path);
    REQUIRE(r.make_bucket("bkt") == st::ok);
    {
        const int probe = ::open(d.path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        REQUIRE(probe >= 0);
        const int f = ::openat(probe, "probe", O_RDWR | O_CREAT | O_CLOEXEC, 0600);
        REQUIRE(f >= 0);
        REQUIRE(::write(f, "x", 1) == 1);
        const bool takes = socketley::page_cache::dontcache(f);
        ::close(f);
        ::close(probe);
        if (!takes)
        {
            MESSAGE("the filesystem of " << d.path << " does not take RWF_DONTCACHE; nothing to see");
            return;
        }
    }
    const std::string big(4u << 20, 'b');
    const std::string small(64u << 10, 's');
    REQUIRE(r.put("bkt", "big", big).status == st::ok);
    REQUIRE(r.put("bkt", "small", small).status == st::ok);
    for (const auto& [key, len, cold] : {std::tuple{"big", big.size(), true}, std::tuple{"small", small.size(), false}})
    {
        open_result o;
        bool fired = false;
        r.store->open_object("bkt", key, 0, [&](open_result got) { o = std::move(got); fired = true; });
        REQUIRE(r.until([&] { return fired; }));
        REQUIRE(o.status == st::ok);
        // Written back, which is when a page written past the cache is let go.
        REQUIRE(::fdatasync(o.fd) == 0);
        const size_t in = resident_pages(o.fd, o.data_off, len);
        const size_t all = (len + 4095) / 4096;
        INFO(key << ": " << in << " of " << all << " pages cached");
        if (cold)
            CHECK(in <= all / 16);
        else
            CHECK(in == all);
        ::close(o.fd);
    }
}

TEST_CASE("a delete removes the object and a later put brings it back")
{
    tmpdir d;
    rig r(d.path);
    REQUIRE(r.make_bucket("bkt") == st::ok);
    REQUIRE(r.put("bkt", "k", "v").status == st::ok);

    bool existed = false;
    CHECK(r.del("bkt", "k", &existed) == st::ok);
    CHECK(existed);
    CHECK(r.store->find("bkt", "k") == nullptr);
    CHECK_FALSE(stdfs::exists(data_path(d.path, "bkt", "k")));
    std::string got;
    CHECK(r.get("bkt", "k", got) == st::no_such_key);

    CHECK(r.del("bkt", "k", &existed) == st::ok);
    CHECK_FALSE(existed);
    CHECK(r.del("nobucket", "k") == st::no_such_bucket);

    REQUIRE(r.put("bkt", "k", "w").status == st::ok);
    REQUIRE(r.get("bkt", "k", got) == st::ok);
    CHECK(got == "w");
    CHECK(r.drop_bucket("bkt") == st::bucket_not_empty);
    CHECK(r.del("bkt", "k") == st::ok);
    CHECK(r.drop_bucket("bkt") == st::ok);
}

TEST_CASE("the ring of changes gives a shard's changes in order, a removal as removed, and none past what it kept")
{
    tmpdir d;
    // A ring of 64 rather than the runtime's 65,536: the same steps, without 65,536 synced puts to pass its end.
    rig r(d.path, 4096, 0, 0, 0, 1, 64);
    REQUIRE(r.store->changes_kept() == 64);
    REQUIRE(r.make_bucket("bkt") == st::ok);
    REQUIRE(r.make_bucket("other") == st::ok);
    const uint64_t start = r.store->changes_mark("bkt", "");
    REQUIRE(r.put("bkt", "a", "1").status == st::ok);
    REQUIRE(r.put("bkt", "dir/x", "2").status == st::ok);
    REQUIRE(r.put("other", "dir/x", "3").status == st::ok);
    REQUIRE(r.put("bkt", "dir/y", "4").status == st::ok);
    REQUIRE(r.del("bkt", "a") == st::ok);

    std::vector<object_store::change_event> got;
    bool more = true;
    REQUIRE(r.store->changes_after("bkt", "", start, 100, got, more));
    CHECK_FALSE(more);
    REQUIRE(got.size() == 4);
    CHECK(got[0].key == "a");
    CHECK_FALSE(got[0].removed);
    CHECK(got[1].key == "dir/x");
    CHECK(got[2].key == "dir/y");
    CHECK(got[3].key == "a");
    CHECK(got[3].removed);
    CHECK(got[0].seq < got[1].seq);
    CHECK(got[2].seq < got[3].seq);

    // A prefix keeps to its folder and another bucket's change is not the bucket's.
    REQUIRE(r.store->changes_after("bkt", "dir/", start, 100, got, more));
    REQUIRE(got.size() == 2);
    CHECK(got[0].key == "dir/x");
    CHECK(got[1].key == "dir/y");
    CHECK(got[0].bucket == "bkt");

    // At most `max`, with more said; and from the last one given, the rest.
    REQUIRE(r.store->changes_after("bkt", "", start, 2, got, more));
    CHECK(got.size() == 2);
    CHECK(more);
    const uint64_t half = got.back().seq;
    REQUIRE(r.store->changes_after("bkt", "", half, 100, got, more));
    CHECK(got.size() == 2);
    CHECK(got.front().key == "dir/y");

    // The mark is the newest change under the prefix: asked from it, nothing is new.
    const uint64_t mark = r.store->changes_mark("bkt", "dir/");
    REQUIRE(r.store->changes_after("bkt", "dir/", mark, 100, got, more));
    CHECK(got.empty());
    // A number this shard never gave is not answered as nothing new.
    CHECK_FALSE(r.store->changes_after("bkt", "", mark + 1000, 100, got, more));

    // Past changes_kept changes, a number from before the bucket's own changes left the ring is answered "list
    // again"; the mark it then has stays good while only other buckets' changes go on leaving it.
    for (size_t i = 0; i < r.store->changes_kept(); ++i)
        REQUIRE(r.put("other", "k", "v").status == st::ok);
    CHECK_FALSE(r.store->changes_after("bkt", "", start, 100, got, more));
    const uint64_t now_mark = r.store->changes_mark("bkt", "");
    REQUIRE(r.store->changes_after("bkt", "", now_mark, 100, got, more));
    CHECK(got.empty());
    REQUIRE(r.put("bkt", "late", "5").status == st::ok);
    REQUIRE(r.store->changes_after("bkt", "", now_mark, 100, got, more));
    REQUIRE(got.size() == 1);
    CHECK(got[0].key == "late");
}

namespace {

std::vector<std::string> keys_of(const list_page& p)
{
    std::vector<std::string> out;
    for (const auto& e : p.objects)
        out.push_back(e.key);
    return out;
}

}   // namespace

TEST_CASE("listing honours prefix, delimiter, start-after, max-keys and resumes exactly")
{
    tmpdir d;
    rig r(d.path);
    REQUIRE(r.make_bucket("bkt") == st::ok);
    for (const char* k : {"a", "b/1", "b/2", "b/sub/x", "c", "d/1", "e", "photos/2020/a.jpg",
                          "photos/2020/b.jpg", "photos/2021/c.jpg", "photos/index.html"})
        REQUIRE(r.put("bkt", k, k).status == st::ok);

    list_page p;
    REQUIRE(r.store->list("bkt", {}, p) == st::ok);
    CHECK(keys_of(p) == std::vector<std::string>{"a", "b/1", "b/2", "b/sub/x", "c", "d/1", "e",
                                                 "photos/2020/a.jpg", "photos/2020/b.jpg",
                                                 "photos/2021/c.jpg", "photos/index.html"});
    CHECK_FALSE(p.truncated);

    list_query q;
    q.delimiter = "/";
    REQUIRE(r.store->list("bkt", q, p) == st::ok);
    CHECK(keys_of(p) == std::vector<std::string>{"a", "c", "e"});
    CHECK(p.prefixes == std::vector<std::string>{"b/", "d/", "photos/"});

    q.prefix = "photos/";
    REQUIRE(r.store->list("bkt", q, p) == st::ok);
    CHECK(keys_of(p) == std::vector<std::string>{"photos/index.html"});
    CHECK(p.prefixes == std::vector<std::string>{"photos/2020/", "photos/2021/"});

    q = {};
    q.prefix = "photos/2020/";
    REQUIRE(r.store->list("bkt", q, p) == st::ok);
    CHECK(keys_of(p) == std::vector<std::string>{"photos/2020/a.jpg", "photos/2020/b.jpg"});

    q = {};
    q.start_after = "b/2";
    q.max_keys    = 3;
    REQUIRE(r.store->list("bkt", q, p) == st::ok);
    CHECK(keys_of(p) == std::vector<std::string>{"b/sub/x", "c", "d/1"});
    CHECK(p.truncated);
    CHECK(p.resume_at == "e");

    // Paged through with resume points, delimiter on: every entry exactly
    // once, common prefixes counting against the page.
    q = {};
    q.delimiter = "/";
    q.max_keys  = 2;
    std::vector<std::string> seen;
    for (int pages = 0; pages < 20; ++pages)
    {
        REQUIRE(r.store->list("bkt", q, p) == st::ok);
        CHECK(p.objects.size() + p.prefixes.size() <= 2);
        for (const auto& e : p.objects)
            seen.push_back(e.key);
        for (const auto& c : p.prefixes)
            seen.push_back(c);
        if (!p.truncated)
            break;
        q.has_resume = true;
        q.resume_at  = p.resume_at;
    }
    std::sort(seen.begin(), seen.end());
    CHECK(seen == std::vector<std::string>{"a", "b/", "c", "d/", "e", "photos/"});

    q = {};
    q.max_keys = 0;
    REQUIRE(r.store->list("bkt", q, p) == st::ok);
    CHECK(p.objects.empty());
    CHECK_FALSE(p.truncated);
    CHECK(r.store->list("nope", {}, p) == st::no_such_bucket);
}

TEST_CASE("a delimiter that matches within the prefix's own length is not a rollup")
{
    tmpdir d;
    rig r(d.path);
    REQUIRE(r.make_bucket("bkt") == st::ok);
    for (const char* k : {"dir/", "dir/a", "dir/b/c", "dirx"})
        REQUIRE(r.put("bkt", k, "1").status == st::ok);

    list_query q;
    q.prefix    = "dir/";
    q.delimiter = "/";
    list_page p;
    REQUIRE(r.store->list("bkt", q, p) == st::ok);
    CHECK(keys_of(p) == std::vector<std::string>{"dir/", "dir/a"});
    CHECK(p.prefixes == std::vector<std::string>{"dir/b/"});
}

TEST_CASE("a marker that is a rolled-up prefix skips the keys behind it")
{
    tmpdir d;
    rig r(d.path);
    REQUIRE(r.make_bucket("bkt") == st::ok);
    for (const char* k : {"a", "b/1", "b/2", "c", "d/1"})
        REQUIRE(r.put("bkt", k, "1").status == st::ok);

    list_query q;
    q.delimiter   = "/";
    q.start_after = "b/";
    list_page p;
    REQUIRE(r.store->list("bkt", q, p) == st::ok);
    CHECK(keys_of(p) == std::vector<std::string>{"c"});
    CHECK(p.prefixes == std::vector<std::string>{"d/"});

    // Without a delimiter the same marker is only a key to start after.
    q.delimiter.clear();
    REQUIRE(r.store->list("bkt", q, p) == st::ok);
    CHECK(keys_of(p) == std::vector<std::string>{"b/1", "b/2", "c", "d/1"});

    // A marker that is a key below the prefix is a key: what follows it, b/2, rolls up into b/, which the caller
    // has not been given.
    q.delimiter   = "/";
    q.start_after = "b/1";
    REQUIRE(r.store->list("bkt", q, p) == st::ok);
    CHECK(keys_of(p) == std::vector<std::string>{"c"});
    CHECK(p.prefixes == std::vector<std::string>{"b/", "d/"});
}

TEST_CASE("a clean restart keeps every object and trusts the journal")
{
    tmpdir d;
    {
        rig r(d.path);
        REQUIRE(r.make_bucket("bkt") == st::ok);
        REQUIRE(r.put("bkt", "one", pattern(1000)).status == st::ok);
        REQUIRE(r.put("bkt", "two", pattern(2000)).status == st::ok);
        REQUIRE(r.del("bkt", "one") == st::ok);
        r.settle();
        r.store->close(true);
    }
    rig again(d.path);
    CHECK(again.report.clean_start);
    CHECK(again.report.objects == 1);
    CHECK(again.report.adopted == 0);
    std::string got;
    REQUIRE(again.get("bkt", "two", got) == st::ok);
    CHECK(got == pattern(2000));
    CHECK(again.get("bkt", "one", got) == st::no_such_key);
    CHECK(again.store->find("bkt", "one") == nullptr);

    // The marker is gone once the store is up, so a crash from here on reads
    // as one.
    CHECK_FALSE(stdfs::exists(d.path + "/.clean.0"));
}

TEST_CASE("a start after a crash removes temporary files and drops records whose file is gone")
{
    tmpdir d;
    {
        rig r(d.path);
        REQUIRE(r.make_bucket("bkt") == st::ok);
        REQUIRE(r.put("bkt", "keep", "keep-body").status == st::ok);
        REQUIRE(r.put("bkt", "lost", "lost-body").status == st::ok);
        r.settle();
    }
    // A body that never got renamed, and a file the disk lost.
    spill(d.path + "/bkt/tmp/deadbeef", pattern(5000));
    stdfs::remove(data_path(d.path, "bkt", "lost"));

    rig again(d.path);
    CHECK_FALSE(again.report.clean_start);
    CHECK(again.report.tmp_removed == 1);
    CHECK(again.report.dropped == 1);
    CHECK(stdfs::is_empty(d.path + "/bkt/tmp"));
    CHECK(again.store->find("bkt", "keep") != nullptr);
    CHECK(again.store->find("bkt", "lost") == nullptr);
    list_page p;
    REQUIRE(again.store->list("bkt", {}, p) == st::ok);
    CHECK(keys_of(p) == std::vector<std::string>{"keep"});
}

TEST_CASE("a rename gives an object its new key with its bytes, ETag and time, and copies nothing")
{
    tmpdir d;
    std::string etag;
    int64_t mtime = 0;
    {
        rig r(d.path);
        REQUIRE(r.make_bucket("bkt") == st::ok);
        const std::string body = pattern(300000);
        REQUIRE(r.put("bkt", "docs/a.bin", body).status == st::ok);
        REQUIRE(r.tag("bkt", "docs/a.bin", std::string("k\0" "v\0", 4)) == st::ok);
        const object_meta before = *r.store->find("bkt", "docs/a.bin");
        etag  = before.etag();
        mtime = before.mtime_ms;
        struct stat a{};
        REQUIRE(::stat(data_path(d.path, "bkt", "docs/a.bin").c_str(), &a) == 0);

        CHECK(r.move("bkt", "docs/a.bin", "moved/b.bin") == st::ok);
        CHECK(r.store->find("bkt", "docs/a.bin") == nullptr);
        const object_meta* m = r.store->find("bkt", "moved/b.bin");
        REQUIRE(m != nullptr);
        CHECK(m->etag() == etag);
        CHECK(m->mtime_ms == mtime);
        CHECK(tags_of(*m) == std::string("k\0" "v\0", 4));
        std::string got;
        REQUIRE(r.get("bkt", "moved/b.bin", got) == st::ok);
        CHECK(got == body);
        CHECK(r.get("bkt", "docs/a.bin", got) == st::no_such_key);
        // The same file under its new name, and the old name and the link gone.
        struct stat b{};
        REQUIRE(::stat(data_path(d.path, "bkt", "moved/b.bin").c_str(), &b) == 0);
        CHECK(b.st_ino == a.st_ino);
        CHECK(b.st_nlink == 1);
        CHECK_FALSE(stdfs::exists(data_path(d.path, "bkt", "docs/a.bin")));
        CHECK(stdfs::is_empty(d.path + "/bkt/tmp"));
        CHECK(r.store->totals().moves == 1);
        CHECK(r.store->totals().objects == 1);

        // Onto an object that is there: refused unless replacing, which leaves one object of the moved bytes.
        REQUIRE(r.put("bkt", "other", "other").status == st::ok);
        CHECK(r.move("bkt", "other", "moved/b.bin") == st::precondition_failed);
        CHECK(r.get("bkt", "other", got) == st::ok);
        CHECK(got == "other");
        CHECK(stdfs::is_empty(d.path + "/bkt/tmp"));
        CHECK(r.move("bkt", "moved/b.bin", "other", true) == st::ok);
        REQUIRE(r.get("bkt", "other", got) == st::ok);
        CHECK(got == body);
        CHECK(r.store->totals().objects == 1);
        CHECK(r.move("bkt", "nothing", "x") == st::no_such_key);
        r.settle();
    }
    // An unclean start reads every header, and every one says the key it now has.
    rig again(d.path);
    CHECK_FALSE(again.report.clean_start);
    std::string got;
    REQUIRE(again.get("bkt", "other", got) == st::ok);
    CHECK(got == pattern(300000));
    CHECK(again.store->find("bkt", "other")->etag() == etag);
    CHECK(again.store->find("bkt", "moved/b.bin") == nullptr);
    CHECK(again.report.corrupt_files == 0);
    // And a tag change after the rename keeps the key.
    CHECK(again.tag("bkt", "other", std::string("t\0" "2\0", 4)) == st::ok);
    again.settle();
    again.crash();
    rig third(d.path);
    REQUIRE(third.store->find("bkt", "other") != nullptr);
    CHECK(tags_of(*third.store->find("bkt", "other")) == std::string("t\0" "2\0", 4));
}

TEST_CASE("a file's named streams: written and read whole, listed, removed, kept through a rename, gone with the file")
{
    tmpdir d;
    rig r(d.path, 4096, 0, 1);
    REQUIRE(r.make_bucket("bkt") == st::ok);
    REQUIRE(r.put("bkt", "doc.txt", "the file").status == st::ok);
    const uint64_t fid = file_id_of(*r.store->find("bkt", "doc.txt"), "bkt", "doc.txt");
    const auto write = [&](const std::string& name, const std::string& data)
    {
        st got = st::io_error;
        bool fired = false;
        r.store->stream_write("bkt", fid, name, data, [&](st s) { got = s; fired = true; });
        REQUIRE(r.until([&] { return fired; }));
        return got;
    };
    const auto read = [&](const std::string& name, std::string& out)
    {
        st got = st::io_error;
        bool fired = false;
        r.store->stream_read("bkt", fid, name, [&](st s, std::string data) { got = s; out = std::move(data); fired = true; });
        REQUIRE(r.until([&] { return fired; }));
        return got;
    };
    const auto names = [&]()
    {
        std::vector<std::string> out;
        bool fired = false;
        r.store->stream_names("bkt", fid, [&](st, std::vector<std::string> n) { out = std::move(n); fired = true; });
        REQUIRE(r.until([&] { return fired; }));
        std::sort(out.begin(), out.end());
        return out;
    };
    const std::string zone = "[ZoneTransfer]\r\nZoneId=3\r\n";
    std::string big(1u << 20, '\0');
    for (size_t i = 0; i < big.size(); ++i)
        big[i] = static_cast<char>(i * 7);
    CHECK(write("Zone.Identifier", zone) == st::ok);
    CHECK(write("dav:props", big) == st::ok);
    std::string got;
    CHECK(read("Zone.Identifier", got) == st::ok);
    CHECK(got == zone);
    CHECK(read("dav:props", got) == st::ok);
    CHECK(got == big);
    CHECK(read("none", got) == st::no_such_key);
    CHECK(names() == std::vector<std::string>{"Zone.Identifier", "dav:props"});
    // Written again: the new bytes whole.
    CHECK(write("Zone.Identifier", "short") == st::ok);
    CHECK(read("Zone.Identifier", got) == st::ok);
    CHECK(got == "short");
    // Past 64 MiB: refused, the stream before it kept.
    CHECK(write("dav:props", std::string(object_store::stream_max_bytes + 1, 'x')) == st::too_large);
    CHECK(read("dav:props", got) == st::ok);
    CHECK(got == big);
    // Removed: gone from the list.
    bool fired = false;
    st rs = st::io_error;
    r.store->stream_remove("bkt", fid, "dav:props", [&](st s) { rs = s; fired = true; });
    REQUIRE(r.until([&] { return fired; }));
    CHECK(rs == st::ok);
    CHECK(names() == std::vector<std::string>{"Zone.Identifier"});
    // The file renamed keeps its id, so its streams.
    CHECK(r.move("bkt", "doc.txt", "moved.txt") == st::ok);
    CHECK(file_id_of(*r.store->find("bkt", "moved.txt"), "bkt", "moved.txt") == fid);
    CHECK(read("Zone.Identifier", got) == st::ok);
    // The sweep sees this file's id among those with streams older than a time to come.
    std::vector<uint64_t> fids;
    fired = false;
    r.store->stream_fids("bkt", static_cast<int64_t>(r.store->now_ms()) + 60000, [&](st, std::vector<uint64_t> f) {
        fids = std::move(f);
        fired = true;
    });
    REQUIRE(r.until([&] { return fired; }));
    CHECK(std::find(fids.begin(), fids.end(), fid) != fids.end());
    fired = false;
    r.store->stream_fids("bkt", 1, [&](st, std::vector<uint64_t> f) { fids = std::move(f); fired = true; });
    REQUIRE(r.until([&] { return fired; }));
    CHECK(fids.empty());
    // The file deleted (no versions kept): its streams go with it.
    CHECK(r.del("bkt", "moved.txt") == st::ok);
    REQUIRE(r.until([&] { std::string x; return read("Zone.Identifier", x) == st::no_such_key; }, 3000));
    CHECK(names().empty());
}

TEST_CASE("a folder's change count grows with every change beneath it, deep or not, and with nothing beside it")
{
    tmpdir d;
    rig r(d.path);
    REQUIRE(r.make_bucket("bkt") == st::ok);
    const auto count = [&](const char* folder) { return r.store->folder_change_count("bkt", folder); };
    const uint64_t root0 = count(""), a0 = count("a/"), b0 = count("b/");
    REQUIRE(r.put("bkt", "a/x.txt", "x").status == st::ok);
    CHECK(count("a/") > a0);
    CHECK(count("") > root0);
    CHECK(count("b/") == b0);
    const uint64_t a1 = count("a/"), deep0 = count("a/deep/");
    REQUIRE(r.put("bkt", "a/deep/er/y.txt", "y").status == st::ok);
    CHECK(count("a/") > a1);
    CHECK(count("a/deep/") > deep0);
    CHECK(count("a/deep/er/") > 0);
    const uint64_t a2 = count("a/");
    CHECK(r.del("bkt", "a/x.txt") == st::ok);
    CHECK(count("a/") > a2);
    CHECK(count("b/") == b0);
    // A folder whose name only begins like another's is another folder.
    const uint64_t ab0 = count("ab/");
    REQUIRE(r.put("bkt", "a/z.txt", "z").status == st::ok);
    CHECK(count("ab/") == ab0);
}

TEST_CASE("a file id finds its key, under the new name after a rename, and nothing once it is deleted")
{
    tmpdir d;
    rig r(d.path);
    REQUIRE(r.make_bucket("bkt") == st::ok);
    REQUIRE(r.put("bkt", "one.txt", "1").status == st::ok);
    REQUIRE(r.put("bkt", "two.txt", "2").status == st::ok);
    const uint64_t one = file_id_of(*r.store->find("bkt", "one.txt"), "bkt", "one.txt");
    const uint64_t two = file_id_of(*r.store->find("bkt", "two.txt"), "bkt", "two.txt");
    CHECK(one != two);
    CHECK(r.store->key_of_id("bkt", one) == "one.txt");
    CHECK(r.store->key_of_id("bkt", two) == "two.txt");
    CHECK(r.move("bkt", "one.txt", "dir/renamed.txt") == st::ok);
    CHECK(r.store->key_of_id("bkt", one) == "dir/renamed.txt");
    CHECK(r.del("bkt", "two.txt") == st::ok);
    CHECK(r.store->key_of_id("bkt", two).empty());
    CHECK(r.store->key_of_id("bkt", 12345).empty());
    CHECK(r.store->key_of_id("nobucket", one).empty());
}

TEST_CASE("a rename in a versioned bucket is left to a copy")
{
    tmpdir d;
    rig r(d.path);
    REQUIRE(r.make_bucket("bkt") == st::ok);
    REQUIRE(r.put("bkt", "a", "a").status == st::ok);
    r.set_doc(bucket_doc::versioning, "bkt", "<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>");
    CHECK(r.move("bkt", "a", "b") == st::not_supported);
    CHECK(r.store->find("bkt", "a") != nullptr);
    CHECK(r.store->find("bkt", "b") == nullptr);
}

TEST_CASE("a rename a crash cut short is undone before its commit and finished after it")
{
    tmpdir d;
    const std::string body = pattern(9000, 3);
    {
        rig r(d.path);
        REQUIRE(r.make_bucket("bkt") == st::ok);
        REQUIRE(r.put("bkt", "before", body).status == st::ok);
        REQUIRE(r.put("bkt", "after", body + "2").status == st::ok);
        r.settle();
    }
    // What the rename leaves when the crash comes after the slot and before the commit, and after the commit and before
    // the old name's removal: a slot naming the new key, and for the second the new key's path the same file.
    const auto rename_slot = [&](const std::string& from, const std::string& to)
    {
        const std::string path = data_path(d.path, "bkt", from);
        std::string head = slurp(path).substr(0, 64 * 1024);
        const decoded_header h = decode_object_header(head);
        REQUIRE(h.status == header_status::ok);
        uint64_t at = 0;
        const std::string slot = encode_rename_slot(h, to, from, at);
        REQUIRE_FALSE(slot.empty());
        const int fd = ::open(path.c_str(), O_WRONLY);
        REQUIRE(fd >= 0);
        REQUIRE(::pwrite(fd, slot.data(), slot.size(), static_cast<off_t>(at)) == static_cast<ssize_t>(slot.size()));
        ::close(fd);
    };
    rename_slot("before", "before-new");
    rename_slot("after", "after-new");
    const std::string to = data_path(d.path, "bkt", "after-new");
    stdfs::create_directories(stdfs::path(to).parent_path());
    REQUIRE(::link(data_path(d.path, "bkt", "after").c_str(), to.c_str()) == 0);

    rig again(d.path);
    CHECK_FALSE(again.report.clean_start);
    CHECK(again.report.corrupt_files == 0);
    std::string got;
    // Undone: the old key with its bytes, and a header that says so again.
    REQUIRE(again.get("bkt", "before", got) == st::ok);
    CHECK(got == body);
    CHECK(again.store->find("bkt", "before-new") == nullptr);
    CHECK(decode_object_header(slurp(data_path(d.path, "bkt", "before")).substr(0, 4096)).key == "before");
    // Finished: the new key alone.
    REQUIRE(again.get("bkt", "after-new", got) == st::ok);
    CHECK(got == body + "2");
    CHECK(again.store->find("bkt", "after") == nullptr);
    CHECK_FALSE(stdfs::exists(data_path(d.path, "bkt", "after")));
    // And a GET of the old key while its rename is in flight still reads it.
    REQUIRE(again.put("bkt", "mid", "mid-body").status == st::ok);
    again.settle();
    rename_slot("mid", "mid-new");
    REQUIRE(again.get("bkt", "mid", got) == st::ok);
    CHECK(got == "mid-body");
    // A tag change meanwhile waits for the rename to be over, and is no damaged header.
    CHECK(again.tag("bkt", "mid", std::string("k\0" "v\0", 4)) == st::busy);
}

TEST_CASE("a file renamed into place whose journal record never landed is adopted")
{
    tmpdir d;
    std::string body = pattern(4321);
    {
        rig r(d.path);
        REQUIRE(r.make_bucket("bkt") == st::ok);
        REQUIRE(r.put("bkt", "first", "one").status == st::ok);
        r.settle();
    }
    // What a crash between the rename and the journal append leaves: the
    // second object's file, and a journal that has never heard of it.
    const std::string jbefore = slurp(journal_path(d.path, "bkt"));
    {
        rig r(d.path);
        REQUIRE(r.put("bkt", "second", body).status == st::ok);
        r.settle();
    }
    spill(journal_path(d.path, "bkt"), jbefore);

    rig again(d.path);
    CHECK(again.report.adopted == 1);
    std::string got;
    REQUIRE(again.get("bkt", "second", got) == st::ok);
    CHECK(got == body);
    const object_meta* m = again.store->find("bkt", "second");
    REQUIRE(m != nullptr);
    CHECK(m->size == body.size());
    CHECK(again.store->find("bkt", "first") != nullptr);
}

TEST_CASE("an overwrite whose journal record never landed serves the new object")
{
    tmpdir d;
    {
        rig r(d.path);
        REQUIRE(r.make_bucket("bkt") == st::ok);
        REQUIRE(r.put("bkt", "k", "old-body").status == st::ok);
        r.settle();
    }
    const std::string jbefore = slurp(journal_path(d.path, "bkt"));
    {
        rig r(d.path);
        REQUIRE(r.put("bkt", "k", "new-body-longer").status == st::ok);
        r.settle();
    }
    spill(journal_path(d.path, "bkt"), jbefore);

    rig again(d.path);
    const object_meta* m = again.store->find("bkt", "k");
    REQUIRE(m != nullptr);
    CHECK(m->size == std::string("new-body-longer").size());
    CHECK(m->md5 == md5_of("new-body-longer"));
}

TEST_CASE("a deleted object does not come back after a crash")
{
    tmpdir d;
    {
        rig r(d.path);
        REQUIRE(r.make_bucket("bkt") == st::ok);
        REQUIRE(r.put("bkt", "gone", "body").status == st::ok);
        REQUIRE(r.put("bkt", "stay", "body").status == st::ok);
        REQUIRE(r.del("bkt", "gone") == st::ok);
        r.settle();
    }
    rig again(d.path);
    CHECK(again.store->find("bkt", "gone") == nullptr);
    CHECK(again.store->find("bkt", "stay") != nullptr);
    CHECK(again.report.adopted == 0);
}

TEST_CASE("a torn journal tail is cut off and the object behind it comes back from its file")
{
    tmpdir d;
    // A long key, so the record is long and what is left of it after a crash
    // is longer than the record the next append writes over it.
    const std::string longkey(300, 'k');
    {
        rig r(d.path);
        REQUIRE(r.make_bucket("bkt") == st::ok);
        REQUIRE(r.put("bkt", "one", "1").status == st::ok);
        REQUIRE(r.put("bkt", longkey, "22").status == st::ok);
        r.settle();
    }
    const std::string j = slurp(journal_path(d.path, "bkt"));
    // The last record with its final bytes missing, as a crash in the middle of the append leaves it.
    spill(journal_path(d.path, "bkt"), j.substr(0, j.size() - 9));

    rig again(d.path);
    CHECK(again.report.torn_tails == 1);
    CHECK(again.store->find("bkt", "one") != nullptr);
    // The file of the second is whole, so it is not lost.
    CHECK(again.store->find("bkt", longkey) != nullptr);

    // And a new append lands on a record boundary with nothing of the old tail
    // behind it: another restart reads a journal that is whole.
    REQUIRE(again.put("bkt", "three", "333").status == st::ok);
    again.settle();
    again.crash();
    rig third(d.path);
    CHECK(third.report.torn_tails == 0);
    CHECK(third.report.rebuilt_journals == 0);
    CHECK(third.store->find("bkt", "three") != nullptr);
    CHECK(third.store->find("bkt", longkey) != nullptr);
}

TEST_CASE("a journal that is lost or damaged in the middle is rebuilt from the files")
{
    for (int variant = 0; variant < 3; ++variant)
    {
        tmpdir d;
        {
            rig r(d.path);
            REQUIRE(r.make_bucket("bkt") == st::ok);
            for (int i = 0; i < 20; ++i)
                REQUIRE(r.put("bkt", "key" + std::to_string(i), pattern(100 + i, i)).status == st::ok);
            REQUIRE(r.del("bkt", "key3") == st::ok);
            r.settle();
        }
        const std::string jp = journal_path(d.path, "bkt");
        std::string j = slurp(jp);
        if (variant == 0)
            stdfs::remove(jp);
        else if (variant == 1)
        {
            j[j.size() / 2] ^= 0x55;
            spill(jp, j);
        }
        else
            spill(jp, std::string(j.size(), 'x'));

        rig again(d.path);
        INFO("variant " << variant);
        // Variant 0 is an empty journal and reads as clean but short, which the
        // unclean start's walk of the files repairs.
        CHECK(again.store->totals().objects == 19);
        CHECK(again.store->find("bkt", "key3") == nullptr);
        for (int i = 0; i < 20; ++i)
        {
            if (i == 3)
                continue;
            std::string got;
            REQUIRE(again.get("bkt", "key" + std::to_string(i), got) == st::ok);
            CHECK(got == pattern(100 + i, i));
        }
        // And the journal on disk now says the same, so the next start needs no repair.
        again.settle();
        again.crash();
        rig third(d.path);
        CHECK(third.store->totals().objects == 19);
        CHECK(third.report.adopted == 0);
    }
}

TEST_CASE("the journal is compacted once garbage outweighs the live objects, and survives a restart")
{
    tmpdir d;
    uint64_t compactions = 0;
    {
        rig r(d.path, /*compact_floor=*/50);
        REQUIRE(r.make_bucket("bkt") == st::ok);
        for (int i = 0; i < 5; ++i)
            REQUIRE(r.put("bkt", "live" + std::to_string(i), "v").status == st::ok);
        // The same key over and over is all garbage.
        for (int i = 0; i < 200; ++i)
            REQUIRE(r.put("bkt", "hot", "v" + std::to_string(i)).status == st::ok);
        r.settle();
        compactions = r.store->totals().compactions;
        CHECK(compactions >= 1);
        // Bounded by the floor and the live set, not by the 205 puts.
        CHECK(r.store->totals().journal_records < 120);
        std::string got;
        REQUIRE(r.get("bkt", "hot", got) == st::ok);
        CHECK(got == "v199");
        r.store->close(true);
    }
    rig again(d.path, 50);
    CHECK(again.store->totals().objects == 6);
    std::string got;
    REQUIRE(again.get("bkt", "hot", got) == st::ok);
    CHECK(got == "v199");
    for (int i = 0; i < 5; ++i)
        CHECK(again.store->find("bkt", "live" + std::to_string(i)) != nullptr);
    CHECK(stdfs::file_size(journal_path(d.path, "bkt")) < 205u * 100u);
}

TEST_CASE("puts that arrive while the journal is being compacted are not lost")
{
    tmpdir d;
    {
        rig r(d.path, 20);
        REQUIRE(r.make_bucket("bkt") == st::ok);
        // Everything in flight at once, so most commits meet a frozen journal.
        int done = 0;
        std::vector<std::shared_ptr<put_op>> ops;
        for (int i = 0; i < 300; ++i)
        {
            st why;
            const std::string body = "body-" + std::to_string(i);
            auto op = r.store->begin_put("bkt", "k" + std::to_string(i % 40), {}, body.size(), true, why);
            REQUIRE(op);
            op->append(body.data(), body.size());
            op->finish(nullptr, [&](put_result res) { CHECK(res.status == st::ok); ++done; });
            ops.push_back(op);
        }
        REQUIRE(r.until([&] { return done == 300; }));
        // A compaction may still be starting behind the last record; a fixed number of turns lost that race on a slow disk.
        CHECK(r.until([&] { return r.store->totals().compactions >= 1 && !r.store->busy(); }));
        r.store->close(true);
    }
    rig again(d.path, 20);
    CHECK(again.report.clean_start);
    CHECK(again.store->totals().objects == 40);
}

TEST_CASE("concurrent puts to one key end with one whole object every reader agrees on")
{
    tmpdir d;
    rig r(d.path);
    REQUIRE(r.make_bucket("bkt") == st::ok);

    constexpr int writers = 24;
    int done = 0;
    std::vector<std::string> bodies;
    std::vector<std::shared_ptr<put_op>> ops;
    for (int i = 0; i < writers; ++i)
        bodies.push_back(pattern(20000 + i * 1111, i));
    for (int i = 0; i < writers; ++i)
    {
        st why;
        auto op = r.store->begin_put("bkt", "same", {}, bodies[i].size(), true, why);
        REQUIRE(op);
        REQUIRE(op->append(bodies[i].data(), bodies[i].size()) == bodies[i].size());
        op->finish(nullptr, [&](put_result res) { CHECK(res.status == st::ok); ++done; });
        ops.push_back(op);
    }
    REQUIRE(r.until([&] { return done == writers; }));

    std::string got;
    object_meta gm;
    REQUIRE(r.get("bkt", "same", got, &gm) == st::ok);
    const object_meta* m = r.store->find("bkt", "same");
    REQUIRE(m != nullptr);
    // The memory and the file name the same winner, and it is one of the bodies, whole.
    CHECK(*m == gm);
    CHECK(md5_of(got) == gm.md5);
    CHECK(std::find(bodies.begin(), bodies.end(), got) != bodies.end());
    CHECK(r.store->totals().objects == 1);
    CHECK(r.store->totals().bytes == got.size());

    r.settle();
    r.crash();
    rig again(d.path);
    const object_meta* am = again.store->find("bkt", "same");
    REQUIRE(am != nullptr);
    CHECK(*am == gm);
}

TEST_CASE("a copy makes a whole second object with the metadata it is given")
{
    tmpdir d;
    rig r(d.path);
    REQUIRE(r.make_bucket("src") == st::ok);
    REQUIRE(r.make_bucket("dst") == st::ok);
    object_meta m;
    m.content_type = "text/x-src";
    m.extra = {{"x-amz-meta-k", "v"}};
    const std::string body = pattern((2u << 20) + 123);
    REQUIRE(r.put("src", "in/orig", body, m).status == st::ok);

    object_meta want = m;
    want.content_type = "text/x-copy";
    want.extra = {{"x-amz-meta-other", "1"}};
    put_result out;
    bool fired = false;
    r.store->copy("src", "in/orig", "dst", "out/copy", want, [&](put_result p) { out = p; fired = true; });
    REQUIRE(r.until([&] { return fired; }));
    REQUIRE(out.status == st::ok);

    std::string got;
    object_meta gm;
    REQUIRE(r.get("dst", "out/copy", got, &gm) == st::ok);
    CHECK(got == body);
    CHECK(gm.content_type == "text/x-copy");
    CHECK(gm.extra == want.extra);
    CHECK(gm.md5 == md5_of(body));
    // The source is untouched.
    REQUIRE(r.get("src", "in/orig", got, &gm) == st::ok);
    CHECK(gm.content_type == "text/x-src");

    // Onto itself, with a new content type.
    fired = false;
    object_meta again = m;
    again.content_type = "text/replaced";
    r.store->copy("src", "in/orig", "src", "in/orig", again, [&](put_result p) { out = p; fired = true; });
    REQUIRE(r.until([&] { return fired; }));
    CHECK(out.status == st::ok);
    REQUIRE(r.get("src", "in/orig", got, &gm) == st::ok);
    CHECK(got == body);
    CHECK(gm.content_type == "text/replaced");

    fired = false;
    r.store->copy("src", "missing", "dst", "x", m, [&](put_result p) { out = p; fired = true; });
    REQUIRE(r.until([&] { return fired; }));
    CHECK(out.status == st::no_such_key);
}

TEST_CASE("a copy's checksum is of its whole bytes, kept from a source that has one and otherwise taken")
{
    tmpdir d;
    rig r(d.path);
    REQUIRE(r.make_bucket("ckb") == st::ok);
    const std::string body = pattern((2u << 20) + 77, 3);
    // A composite value is of parts, and a whole one is kept as it is even when nothing checks it.
    object_meta comp;
    set_checksum_b64(comp, checksum_algo::sha256, socketley::base64::encode(std::string(32, 'f')) + "-3");
    REQUIRE(comp.checksum.composite == 3);
    REQUIRE(r.put("ckb", "comp", body, comp).status == st::ok);
    object_meta whole;
    set_checksum_b64(whole, checksum_algo::crc32, "AAAAAA==");
    REQUIRE(whole.checksum);
    REQUIRE(r.put("ckb", "whole", body, whole).status == st::ok);

    auto sum_of = [&](checksum_algo a)
    {
        checksum_stream s(a);
        s.update(body.data(), body.size());
        return s.peek_b64();
    };
    auto copied = [&](const std::string& src, const std::string& dst, checksum_algo a)
    {
        put_result out;
        bool fired = false;
        r.store->copy("ckb", src, "ckb", dst, object_meta{}, [&](put_result p) { out = std::move(p); fired = true; }, a);
        REQUIRE(r.until([&] { return fired; }));
        REQUIRE(out.status == st::ok);
        std::string got;
        object_meta gm;
        REQUIRE(r.get("ckb", dst, got, &gm) == st::ok);
        CHECK(got == body);
        CHECK(gm.extra.empty());
        CHECK(gm.extra == out.meta.extra);
        CHECK(gm.checksum == out.meta.checksum);
        return gm.checksum ? std::string(checksum_header(gm.checksum.algo)) + ":" + gm.checksum.b64() : std::string{};
    };
    CHECK(copied("comp", "c-sha", checksum_algo::sha256) == "x-amz-checksum-sha256:" + sum_of(checksum_algo::sha256));
    CHECK(copied("comp", "c-crc", checksum_algo::crc32c) == "x-amz-checksum-crc32c:" + sum_of(checksum_algo::crc32c));
    CHECK(copied("comp", "c-none", checksum_algo::none).empty());
    CHECK(copied("whole", "w-kept", checksum_algo::crc32) == "x-amz-checksum-crc32:AAAAAA==");
    CHECK(copied("whole", "w-sha1", checksum_algo::sha1) == "x-amz-checksum-sha1:" + sum_of(checksum_algo::sha1));
}

TEST_CASE("a quota refuses a body that would not fit and counts what it holds")
{
    tmpdir d;
    rig r(d.path, 4096, /*max_bytes=*/100000);
    REQUIRE(r.make_bucket("bkt") == st::ok);
    CHECK(r.put("bkt", "a", pattern(60000)).status == st::ok);
    CHECK(r.put("bkt", "big", pattern(60000)).status == st::storage_full);
    // The unlink is on the ring, and a loaded disk takes longer than a fixed number of turns.
    CHECK(r.until([&] { return stdfs::is_empty(d.path + "/bkt/tmp"); }));
    CHECK(r.put("bkt", "small", pattern(30000)).status == st::ok);
    // Overwriting frees what the old body held.
    CHECK(r.del("bkt", "a") == st::ok);
    CHECK(r.put("bkt", "big", pattern(60000)).status == st::ok);

    // A body of unknown length is held to the quota as it grows.
    st why;
    auto op = r.store->begin_put("bkt", "grow", {}, 0, false, why);
    REQUIRE(op);
    const std::string chunk = pattern(50000);
    bool failed = false;
    op->on_failed([&](st s) { failed = (s == st::storage_full); });
    for (int i = 0; i < 4 && !failed; ++i)
    {
        size_t off = 0;
        while (off < chunk.size() && !failed)
        {
            const size_t took = op->append(chunk.data() + off, chunk.size() - off);
            off += took;
            if (took == 0)
                break;
        }
    }
    CHECK(failed);
    op->abort();
    r.settle();
}

TEST_CASE("an object too large for a single put is refused before a byte is taken")
{
    tmpdir d;
    rig r(d.path);
    REQUIRE(r.make_bucket("bkt") == st::ok);
    st why = st::ok;
    auto op = r.store->begin_put("bkt", "k", {}, (5ull << 30) + 1, true, why);
    CHECK_FALSE(op);
    CHECK(why == st::too_large);

    std::string longkey(1025, 'k');
    op = r.store->begin_put("bkt", longkey, {}, 1, true, why);
    CHECK_FALSE(op);
    CHECK(why == st::key_too_long);

    // A key every listing writes out as it is must be UTF-8 a parser takes: no stray byte, overlong form or surrogate.
    for (const std::string_view bad : {std::string_view("a\xff" "b"), std::string_view("\xc0\xaf"),
                                       std::string_view("\xed\xa0\x80"), std::string_view("caf\xc3")})
    {
        CHECK(key_name_status(bad) == st::invalid_key_name);
        op = r.store->begin_put("bkt", bad, {}, 1, true, why);
        CHECK_FALSE(op);
        CHECK(why == st::invalid_key_name);
    }
    CHECK(key_name_status("caf\xc3\xa9/\xf0\x9f\x93\x81 \x01") == st::ok);
    CHECK(key_name_status("") == st::key_too_long);

    object_meta big;
    big.extra = {{"x-amz-meta-x", std::string(9000, 'v')}};
    op = r.store->begin_put("bkt", "k", big, 1, true, why);
    CHECK_FALSE(op);
    CHECK(why == st::metadata_too_large);
}

TEST_CASE("an aborted put leaves nothing behind")
{
    tmpdir d;
    rig r(d.path);
    REQUIRE(r.make_bucket("bkt") == st::ok);
    st why;
    auto op = r.store->begin_put("bkt", "k", {}, 0, false, why);
    REQUIRE(op);
    const std::string body = pattern(2u << 20);
    size_t off = 0;
    while (off < body.size())
    {
        const size_t took = op->append(body.data() + off, std::min<size_t>(100000, body.size() - off));
        if (!took)
            break;
        off += took;
    }
    r.settle();
    op->abort();
    // The unlink is on the ring, and a loaded disk takes longer than a fixed number of turns.
    CHECK(r.until([&] { return stdfs::is_empty(d.path + "/bkt/tmp"); }));
    CHECK(r.store->find("bkt", "k") == nullptr);
    // The bucket can be removed again: nothing holds it.
    CHECK(r.drop_bucket("bkt") == st::ok);
}

TEST_CASE("a bucket removed while empty leaves no directory and can be made again")
{
    tmpdir d;
    {
        rig r(d.path);
        REQUIRE(r.make_bucket("gone") == st::ok);
        REQUIRE(r.put("gone", "k", "v").status == st::ok);
        REQUIRE(r.del("gone", "k") == st::ok);
        REQUIRE(r.drop_bucket("gone") == st::ok);
        CHECK_FALSE(stdfs::exists(d.path + "/gone"));
        REQUIRE(r.make_bucket("gone") == st::ok);
        std::string got;
        CHECK(r.get("gone", "k", got) == st::no_such_key);
        r.settle();
    }
    rig again(d.path);
    CHECK(again.store->has_bucket("gone"));
    // The renamed directory was removed at this start.
    CHECK(stdfs::is_empty(d.path + "/.trash"));
}

TEST_CASE("prefix successor jumps over a whole rolled-up prefix even with high bytes")
{
    tmpdir d;
    rig r(d.path);
    REQUIRE(r.make_bucket("bkt") == st::ok);
    const std::string hi = std::string("a\xF4\x8F\xBF\xBF") + "/x";
    for (const std::string& k : {std::string("a\xF4\x8F\xBF\xBF") + "/1", hi, std::string("a\xF4\x8F\xBF\xBF") + "/z",
                                 std::string("bkt")})
        REQUIRE(r.put("bkt", k, "1").status == st::ok);
    list_query q;
    q.delimiter = "/";
    list_page p;
    REQUIRE(r.store->list("bkt", q, p) == st::ok);
    CHECK(keys_of(p) == std::vector<std::string>{"bkt"});
    CHECK(p.prefixes == std::vector<std::string>{std::string("a\xF4\x8F\xBF\xBF") + "/"});
}

namespace {

size_t count_dirs(const std::string& p)
{
    size_t n = 0;
    for (const auto& e : stdfs::directory_iterator(p))
        n += e.is_directory() ? 1 : 0;
    return n;
}

}   // namespace

TEST_CASE("a bucket has its 256 object directories from the start and a put makes none")
{
    tmpdir d;
    rig r(d.path);
    REQUIRE(r.make_bucket("bkt") == st::ok);
    CHECK(count_dirs(d.path + "/bkt/data") == 256);
    const uint64_t synced = r.store->totals().fsyncs;
    for (int i = 0; i < 200; ++i)
        REQUIRE(r.put("bkt", "key-" + std::to_string(i), "v").status == st::ok);
    CHECK(count_dirs(d.path + "/bkt/data") == 256);
    // Every object is one directory down, at the first two hex digits of its hash.
    const std::string h = key_hash("key-7");
    CHECK(stdfs::exists(d.path + "/bkt/data/" + h.substr(0, 2) + "/" + h));
    // No put synced a directory it had to make: file, directory and journal, at most.
    CHECK(r.store->totals().fsyncs - synced <= 3u * 200u);
}

TEST_CASE("puts one after another sync their file and directory and no journal between them")
{
    tmpdir d;
    rig r(d.path);
    REQUIRE(r.make_bucket("bkt") == st::ok);
    REQUIRE(r.put("bkt", "first", "v").status == st::ok);
    REQUIRE(r.until([&] { return !r.store->busy(); }));
    const uint64_t synced  = r.store->totals().fsyncs;
    const uint64_t written = stdfs::file_size(journal_path(d.path, "bkt"));
    for (int i = 0; i < 20; ++i)
        REQUIRE(r.put("bkt", "key-" + std::to_string(i), "v").status == st::ok);
    REQUIRE(r.until([&] { return !r.store->busy(); }));
    // A journal sync issued behind each answer would be waited for by the next put's own.
    CHECK(r.store->totals().fsyncs - synced == 2u * 20u);
    // The records are written all the same, and only their sync is left for later.
    CHECK(stdfs::file_size(journal_path(d.path, "bkt")) > written);
}

TEST_CASE("an answered put and an answered delete survive the loss of the journal behind them")
{
    tmpdir d;
    uint64_t after_a = 0;
    {
        rig r(d.path);
        REQUIRE(r.make_bucket("bkt") == st::ok);
        REQUIRE(r.put("bkt", "a", "first").status == st::ok);
        r.settle();
        after_a = stdfs::file_size(journal_path(d.path, "bkt"));
        // Answered, and the journal has not necessarily heard of them yet.
        REQUIRE(r.put("bkt", "b", "second").status == st::ok);
        REQUIRE(r.put("bkt", "c", "third").status == st::ok);
        REQUIRE(r.del("bkt", "a") == st::ok);
        r.settle();
    }
    // What a crash may leave: the journal as it was after the first put only.
    stdfs::resize_file(journal_path(d.path, "bkt"), after_a);
    REQUIRE_FALSE(stdfs::exists(d.path + "/.clean.0"));

    rig again(d.path);
    CHECK_FALSE(again.report.clean_start);
    std::string got;
    // The delete was answered, the file is gone, and the record that said so is not needed.
    CHECK(again.get("bkt", "a", got) == st::no_such_key);
    CHECK(again.get("bkt", "b", got) == st::ok);
    CHECK(got == "second");
    CHECK(again.get("bkt", "c", got) == st::ok);
    CHECK(got == "third");
    list_query q;
    list_page p;
    REQUIRE(again.store->list("bkt", q, p) == st::ok);
    CHECK(keys_of(p) == std::vector<std::string>{"b", "c"});
    CHECK(again.report.dropped == 1);
    CHECK(again.report.adopted == 2);
}

TEST_CASE("a clean stop right behind the last answer still leaves a journal the next start trusts")
{
    tmpdir d;
    {
        rig r(d.path);
        REQUIRE(r.make_bucket("bkt") == st::ok);
        for (int i = 0; i < 20; ++i)
            REQUIRE(r.put("bkt", "k" + std::to_string(i), "v").status == st::ok);
        REQUIRE(r.del("bkt", "k3") == st::ok);
        // No settling: the records of the last answers may still be queued.
        r.store->close(true);
    }
    REQUIRE(stdfs::exists(d.path + "/.clean.0"));
    rig again(d.path);
    CHECK(again.report.clean_start);
    CHECK(again.report.adopted == 0);
    CHECK(again.report.dropped == 0);
    // The listing is the journal's, since nothing was walked: the last delete must be in it.
    list_query q;
    list_page p;
    REQUIRE(again.store->list("bkt", q, p) == st::ok);
    CHECK(p.objects.size() == 19);
    CHECK(again.store->find("bkt", "k3") == nullptr);
    CHECK(again.store->find("bkt", "k19") != nullptr);
}

namespace {

// An open of shard `shard` of `nshards` on `dir` by a store of its own, as a process starting beside another does.
bool open_beside(const std::string& dir, uint32_t shard, uint32_t nshards, std::string& err)
{
    struct quiet : io_handler
    {
        void on_cqe(struct io_uring_cqe*) override {}
    } h;
    event_loop loop{64};
    REQUIRE(loop.init());
    file_io io(loop, &h);
    store_options o;
    o.dir     = dir;
    o.shard   = shard;
    o.nshards = nshards;
    object_store s(loop, io, o);
    return s.open(err);
}

}   // namespace

TEST_CASE("a store on a shard another still holds waits, is refused, and opens once the first has closed")
{
    tmpdir d;
    rig r(d.path, 4096, 0, 0, 0, 2);
    REQUIRE(r.make_bucket("bkt") == st::ok);
    // Another shard under the same count is not this one's to wait for.
    std::string err;
    auto began = std::chrono::steady_clock::now();
    CHECK(open_beside(d.path, 1, 2, err));
    CHECK(std::chrono::steady_clock::now() - began < dir_lock_wait);

    began = std::chrono::steady_clock::now();
    CHECK_FALSE(open_beside(d.path, 0, 2, err));
    CHECK(std::chrono::steady_clock::now() - began >= dir_lock_wait);
    CHECK(err.find("shard 0 of") != std::string::npos);

    r.settle();
    r.store->close(true);
    CHECK(open_beside(d.path, 0, 2, err));
    INFO(err);
}

TEST_CASE("a store under another shard count waits for every shard of the old count still held, and not for its siblings")
{
    tmpdir d;
    // Two shards of four still stopping, the second of a number the new count of two does not have.
    auto old1 = std::make_unique<rig>(d.path, 4096, 0, 0, 1, 4);
    auto old3 = std::make_unique<rig>(d.path, 4096, 0, 0, 3, 4);
    std::string err;
    // A sibling under the old count is not waited for.
    auto began = std::chrono::steady_clock::now();
    CHECK(open_beside(d.path, 2, 4, err));
    CHECK(std::chrono::steady_clock::now() - began < dir_lock_wait);

    // Shard 0 of two has no old process on its own number and waits for those under four.
    began = std::chrono::steady_clock::now();
    CHECK_FALSE(open_beside(d.path, 0, 2, err));
    CHECK(std::chrono::steady_clock::now() - began >= dir_lock_wait);
    CHECK(err.find("under another shard count") != std::string::npos);

    // With shard 1 of four gone, shard 3 of four, which no shard of two replaces, still holds both back.
    old1->store->close(true);
    old1.reset();
    CHECK_FALSE(open_beside(d.path, 0, 2, err));
    CHECK(err.find("shard 3, under another shard count") != std::string::npos);

    old3->store->close(true);
    old3.reset();
    CHECK(open_beside(d.path, 0, 2, err));
    CHECK(open_beside(d.path, 1, 2, err));
    INFO(err);
}

TEST_CASE("an object directory that has gone is made again by the next put and by the next start")
{
    tmpdir d;
    const std::string h = key_hash("lost");
    {
        rig r(d.path);
        REQUIRE(r.make_bucket("bkt") == st::ok);
        stdfs::remove(d.path + "/bkt/data/" + h.substr(0, 2));
        // Nothing is in it, so the put has to make it.
        REQUIRE(r.put("bkt", "lost", "body").status == st::ok);
        std::string got;
        REQUIRE(r.get("bkt", "lost", got) == st::ok);
        CHECK(got == "body");
        r.settle();
    }
    stdfs::remove_all(d.path + "/bkt/data/00");
    rig again(d.path);
    CHECK(count_dirs(d.path + "/bkt/data") == 256);
    std::string got;
    CHECK(again.get("bkt", "lost", got) == st::ok);
}

TEST_CASE("a copy of an object file away from its key's path does not stand in for a file that is gone")
{
    tmpdir d;
    {
        rig r(d.path);
        REQUIRE(r.make_bucket("bkt") == st::ok);
        REQUIRE(r.put("bkt", "a", "alpha").status == st::ok);
        REQUIRE(r.put("bkt", "b", "beta").status == st::ok);
        r.settle();
    }
    // A delete of b whose record never landed, and a copy of a's file in a
    // directory its key does not lead to: as many whole files as records.
    stdfs::remove(data_path(d.path, "bkt", "b"));
    const std::string h     = key_hash("a");
    const std::string other = h.substr(0, 2) == "00" ? "01" : "00";
    stdfs::copy_file(data_path(d.path, "bkt", "a"), d.path + "/bkt/data/" + other + "/" + h);

    rig again(d.path);
    CHECK_FALSE(again.report.clean_start);
    CHECK(again.report.dropped == 1);
    CHECK(again.store->find("bkt", "b") == nullptr);
    CHECK(again.store->find("bkt", "a") != nullptr);
    list_page p;
    REQUIRE(again.store->list("bkt", {}, p) == st::ok);
    CHECK(keys_of(p) == std::vector<std::string>{"a"});
}

TEST_CASE("an overwrite of the same size whose journal record never landed serves the new object")
{
    tmpdir d;
    {
        rig r(d.path);
        REQUIRE(r.make_bucket("bkt") == st::ok);
        REQUIRE(r.put("bkt", "k", "old-body").status == st::ok);
        r.settle();
    }
    const std::string jbefore = slurp(journal_path(d.path, "bkt"));
    {
        rig r(d.path);
        REQUIRE(r.put("bkt", "k", "new-body").status == st::ok);
        r.settle();
    }
    spill(journal_path(d.path, "bkt"), jbefore);

    // Same name and same size as the record says, so only the header tells them apart.
    rig again(d.path);
    CHECK(again.report.adopted == 1);
    const object_meta* m = again.store->find("bkt", "k");
    REQUIRE(m != nullptr);
    CHECK(m->md5 == md5_of("new-body"));
    std::string got;
    REQUIRE(again.get("bkt", "k", got) == st::ok);
    CHECK(got == "new-body");
}

namespace {

// Sets an environment variable for as long as it lives.
struct env_var
{
    std::string name;
    env_var(const char* n, const char* v) : name(n) { ::setenv(n, v, 1); }
    ~env_var() { ::unsetenv(name.c_str()); }
};

void crash_start_everywhere()
{
    tmpdir d;
    const char* buckets[] = {"bkt-a", "bkt-b", "bkt-c"};
    std::map<std::string, uint64_t> half;
    {
        rig r(d.path);
        for (const char* b : buckets)
        {
            REQUIRE(r.make_bucket(b) == st::ok);
            for (int i = 0; i < 300; ++i)
                REQUIRE(r.put(b, "key-" + std::to_string(i), std::string(b) + std::to_string(i)).status == st::ok);
        }
        r.settle();
        for (const char* b : buckets)
            half[b] = stdfs::file_size(journal_path(d.path, b));
        for (const char* b : buckets)
        {
            for (int i = 300; i < 600; ++i)
                REQUIRE(r.put(b, "key-" + std::to_string(i), std::string(b) + std::to_string(i)).status == st::ok);
            for (int i = 0; i < 100; ++i)
                REQUIRE(r.del(b, "key-" + std::to_string(i)) == st::ok);
            // An overwrite of the same size, which only the header tells from the record.
            for (int i = 100; i < 150; ++i)
                REQUIRE(r.put(b, "key-" + std::to_string(i), std::string(b) + "Z" + std::to_string(i).substr(1)).status == st::ok);
        }
        r.settle();
    }
    // The journals as they were half way, which is what a crash that lost the last group commits leaves.
    for (const char* b : buckets)
        stdfs::resize_file(journal_path(d.path, b), half[b]);

    rig again(d.path);
    CHECK_FALSE(again.report.clean_start);
    CHECK(again.report.objects == 3u * 500u);
    CHECK(again.report.dropped == 3u * 100u);
    CHECK(again.report.adopted == 3u * (300u + 50u));
    for (const char* b : buckets)
        for (int i = 0; i < 600; ++i)
        {
            const std::string key = "key-" + std::to_string(i);
            const object_meta* m  = again.store->find(b, key);
            INFO(b << " " << key);
            if (i < 100)
            {
                CHECK(m == nullptr);
                continue;
            }
            REQUIRE(m != nullptr);
            const std::string body = i < 150 ? std::string(b) + "Z" + std::to_string(i).substr(1)
                                             : std::string(b) + std::to_string(i);
            CHECK(m->md5 == md5_of(body));
        }
}

size_t open_fds()
{
    size_t n = 0;
    for ([[maybe_unused]] const auto& e : stdfs::directory_iterator("/proc/self/fd"))
        ++n;
    return n;
}

}   // namespace

TEST_CASE("a start after a crash finds every adoption and every loss in every object directory of every bucket")
{
    // As many threads as CPUs with many headers in flight, then one thread
    // reading one file at a time, then several threads one file each through a ring.
    SUBCASE("the default walk") { crash_start_everywhere(); }
    SUBCASE("one thread, no ring")
    {
        env_var t("SOCKETLEY_STORAGE_RECOVERY_THREADS", "1");
        env_var w("SOCKETLEY_STORAGE_RECOVERY_DEPTH", "0");
        crash_start_everywhere();
    }
    SUBCASE("three threads, one file in flight each")
    {
        env_var t("SOCKETLEY_STORAGE_RECOVERY_THREADS", "3");
        env_var w("SOCKETLEY_STORAGE_RECOVERY_DEPTH", "1");
        crash_start_everywhere();
    }
}

TEST_CASE("the walk of the object files keeps within the descriptors RLIMIT_NOFILE leaves and finds every object")
{
    tmpdir d;
    {
        rig r(d.path);
        REQUIRE(r.make_bucket("bkt") == st::ok);
        r.store->close(true);
    }
    // Written straight into place, some twenty to a directory, and no journal
    // knows them, as a crash that took every record leaves them.
    constexpr int count = 5000;
    for (int i = 0; i < count; ++i)
    {
        const std::string key = "k" + std::to_string(i);
        object_meta m;
        m.size = 1;
        m.md5  = md5_of("v");
        spill(data_path(d.path, "bkt", key), encode_object_header(key, m) + "v");
    }
    stdfs::remove(d.path + "/.clean.0");

    // In a child, since a hard limit once lowered stays lowered, and after the
    // ring, whose table of registered files the limit would refuse.
    const pid_t pid = ::fork();
    REQUIRE(pid >= 0);
    if (pid == 0)
    {
        struct quiet : io_handler
        {
            void on_cqe(struct io_uring_cqe*) override {}
        } h;
        event_loop loop{256};
        if (!loop.init())
            ::_exit(10);
        file_io io(loop, &h);
        // Room for the store and a few files more, far fewer than the threads would hold at full depth.
        struct rlimit low{};
        low.rlim_cur = low.rlim_max = open_fds() + 12;
        if (::setrlimit(RLIMIT_NOFILE, &low) < 0)
            ::_exit(11);
        store_options o;
        o.dir = d.path;
        object_store s(loop, io, o);
        recovery_report rep;
        std::string err;
        if (!s.open(err, &rep))
        {
            std::fprintf(stderr, "open: %s\n", err.c_str());
            ::_exit(12);
        }
        const bool good = !rep.clean_start && rep.objects == count && rep.adopted == count &&
                          s.find("bkt", "k4999") != nullptr;
        s.close(false);
        ::_exit(good ? 0 : 13);
    }
    int status = 0;
    REQUIRE(::waitpid(pid, &status, 0) == pid);
    REQUIRE(WIFEXITED(status));
    CHECK(WEXITSTATUS(status) == 0);
}

TEST_CASE("a body hashed on the pool's threads stores the same bytes and the same ETag as one hashed in line")
{
    tmpdir d;
    rig r(d.path, 4096, 0, 2);
    REQUIRE(r.make_bucket("bkt") == st::ok);
    // Below, at and above the size from which a body is handed to the pool, and
    // several buffers long, so digest jobs are outstanding when the next bytes arrive.
    for (size_t size : {size_t{100} * 1024, size_t{256} * 1024 - 1, size_t{256} * 1024, size_t{3} * 1024 * 1024 + 17,
                        size_t{9} * 1024 * 1024})
    {
        const std::string body = pattern(size, static_cast<unsigned>(size));
        const uint64_t before = r.pool->submitted();
        const put_result res = r.put("bkt", "k" + std::to_string(size), body, {}, 70001);
        REQUIRE(res.status == st::ok);
        CHECK(res.meta.md5 == md5_of(body));
        CHECK(res.meta.size == size);
        std::string got;
        REQUIRE(r.get("bkt", "k" + std::to_string(size), got) == st::ok);
        CHECK(got == body);
        if (size >= 256 * 1024)
            CHECK(r.pool->submitted() > before);
        else
            CHECK(r.pool->submitted() == before);
    }
}

TEST_CASE("a digest that disagrees with the body refuses it after the pool has finished, and leaves nothing")
{
    tmpdir d;
    rig r(d.path, 4096, 0, 2);
    REQUIRE(r.make_bucket("bkt") == st::ok);
    const std::string body = pattern(2 * 1024 * 1024, 5);
    const md5_t wrong = md5_of("something else");
    CHECK(r.put("bkt", "bad", body, {}, 100000, &wrong).status == st::bad_digest);
    std::string got;
    CHECK(r.get("bkt", "bad", got) == st::no_such_key);
    // The unlink is on the ring, and a loaded disk takes longer than a fixed number of turns.
    CHECK(r.until([&] { return stdfs::is_empty(d.path + "/bkt/tmp"); }));
    const md5_t right = md5_of(body);
    CHECK(r.put("bkt", "good", body, {}, 100000, &right).status == st::ok);
}

TEST_CASE("a body given up while the pool is still reading it leaves no temporary file and a store that stops cleanly")
{
    tmpdir d;
    {
        rig r(d.path, 4096, 0, 2);
        REQUIRE(r.make_bucket("bkt") == st::ok);
        st why = st::ok;
        const std::string body = pattern(4 * 1024 * 1024, 9);
        auto op = r.store->begin_put("bkt", "half", {}, body.size(), true, why);
        REQUIRE(op);
        size_t off = 0;
        for (int i = 0; i < 6 && off < body.size(); ++i)
            off += op->append(body.data() + off, 300000);
        // Digest jobs are queued or running for what was appended.
        op->abort();
        op.reset();
        // The unlink is on the ring, and a loaded disk takes longer than a fixed number of turns.
        CHECK(r.until([&] { return stdfs::is_empty(d.path + "/bkt/tmp"); }));
        std::string got;
        CHECK(r.get("bkt", "half", got) == st::no_such_key);
        // A put after the abandoned one still goes through the pool.
        const std::string ok = pattern(1024 * 1024, 3);
        CHECK(r.put("bkt", "after", ok).status == st::ok);
    }
}

TEST_CASE("an object's path is the first two digits of its key's hash, a slash and the hash")
{
    for (const char* k : {"", "a", "key-7", "photos/2026/12/10/IMG_0001.jpg"})
    {
        const std::string h = key_hash(k);
        CHECK(object_rel_path(k) == h.substr(0, 2) + "/" + h);
    }
}

TEST_CASE("a full hot cache trades the coldest copy's storage for the new one and holds each copy exactly")
{
    tmpdir d;
    ::setenv("SOCKETLEY_STORAGE_HOT_BYTES", "10000", 1);
    rig r(d.path);
    ::unsetenv("SOCKETLEY_STORAGE_HOT_BYTES");
    REQUIRE(r.make_bucket("bkt") == st::ok);

    // Sizes that shrink and grow, so a traded buffer is larger, smaller or the same as the copy put in it.
    const size_t sizes[] = {3000, 3000, 3000, 1000, 2500, 3000, 400, 2900, 3000, 3000, 100, 3000};
    std::vector<std::string> keys, bodies;
    for (size_t i = 0; i < std::size(sizes); ++i)
    {
        keys.push_back("t" + std::to_string(i));
        bodies.push_back(pattern(sizes[i], static_cast<unsigned>(i + 7)));
        REQUIRE(r.put("bkt", keys[i], bodies[i]).status == st::ok);
        r.store->hot_put("bkt", keys[i], *r.store->find("bkt", keys[i]), bodies[i]);
        CHECK(r.store->hot_bytes() <= 10000);
        for (size_t j = 0; j <= i; ++j)
            if (const std::string* hot = r.store->hot_get("bkt", keys[j], *r.store->find("bkt", keys[j])))
                CHECK(*hot == bodies[j]);
        const std::string* now = r.store->hot_get("bkt", keys[i], *r.store->find("bkt", keys[i]));
        REQUIRE(now != nullptr);
        CHECK(*now == bodies[i]);
    }
    for (const auto& k : keys)
        REQUIRE(r.del("bkt", k) == st::ok);
    CHECK(r.store->hot_bytes() == 0);
}

TEST_CASE("a hot copy answers only the version the index names, and keeps within its budget")
{
    tmpdir d;
    ::setenv("SOCKETLEY_STORAGE_HOT_BYTES", "10000", 1);
    rig r(d.path);
    ::unsetenv("SOCKETLEY_STORAGE_HOT_BYTES");
    REQUIRE(r.make_bucket("bkt") == st::ok);

    const std::string v1 = pattern(3000, 1), v2 = pattern(3000, 2);
    REQUIRE(r.put("bkt", "k", v1).status == st::ok);
    const object_meta m1 = *r.store->find("bkt", "k");
    r.store->hot_put("bkt", "k", m1, v1);
    const std::string* hot = r.store->hot_get("bkt", "k", m1);
    REQUIRE(hot != nullptr);
    CHECK(*hot == v1);

    // A read of the old file that finishes after the overwrite committed.
    REQUIRE(r.put("bkt", "k", v2).status == st::ok);
    const object_meta m2 = *r.store->find("bkt", "k");
    r.store->hot_put("bkt", "k", m1, v1);
    CHECK(r.store->hot_bytes() == 0);
    CHECK(r.store->hot_get("bkt", "k", m2) == nullptr);

    // A copy whose version is not the one asked for is dropped, not answered.
    r.store->hot_put("bkt", "k", m2, v2);
    REQUIRE(r.store->hot_get("bkt", "k", m2) != nullptr);
    CHECK(r.store->hot_get("bkt", "k", m1) == nullptr);
    CHECK(r.store->hot_bytes() == 0);

    // The least recently answered go first, as many as the budget needs.
    auto warm = [&](const char* k, size_t n)
    {
        const std::string body = pattern(n, static_cast<unsigned>(k[0]));
        REQUIRE(r.put("bkt", k, body).status == st::ok);
        r.store->hot_put("bkt", k, *r.store->find("bkt", k), body);
    };
    auto held = [&](const char* k) { return r.store->hot_get("bkt", k, *r.store->find("bkt", k)) != nullptr; };
    warm("a", 3000);
    warm("b", 3000);
    warm("c", 3000);
    REQUIRE(held("a"));
    warm("d", 6000);
    CHECK(r.store->hot_bytes() <= 10000);
    CHECK(held("a"));
    CHECK_FALSE(held("b"));
    CHECK_FALSE(held("c"));
    CHECK(held("d"));

    // The one-lookup form names the index's own record, and follows it through an overwrite.
    r.store->hot_put("bkt", "k", *r.store->find("bkt", "k"), v2);
    object_store::hot_hit hit;
    REQUIRE(r.store->hot_find("bkt", "k", hit));
    CHECK(hit.meta == r.store->find("bkt", "k"));
    CHECK(*hit.body == v2);
    REQUIRE(r.put("bkt", "k", v1).status == st::ok);
    CHECK_FALSE(r.store->hot_find("bkt", "k", hit));
    r.store->hot_put("bkt", "k", *r.store->find("bkt", "k"), v1);
    REQUIRE(r.store->hot_find("bkt", "k", hit));
    CHECK(hit.meta == r.store->find("bkt", "k"));
    CHECK(*hit.body == v1);

    for (const char* k : {"a", "b", "c", "d", "k"})
        REQUIRE(r.del("bkt", k) == st::ok);
    CHECK(r.store->hot_bytes() == 0);
}

TEST_CASE("a copy of another shard's key is kept unless a drop of it arrived while it was being read")
{
    tmpdir d;
    rig r(d.path);
    REQUIRE(r.make_bucket("bkt") == st::ok);

    auto meta_of = [](const std::string& body) { object_meta m; m.size = body.size(); m.md5 = md5_of(body); return m; };
    auto held = [&](const char* k, std::string* body = nullptr)
    {
        object_store::hot_hit hit;
        const bool h = r.store->hot_find("bkt", k, hit);
        if (h)
            CHECK(hit.foreign);
        if (h && body)
            *body = *hit.body;
        return h;
    };
    const std::string v1 = pattern(2000, 1), v2 = pattern(2000, 2);

    // A read with no drop in between is kept and answered whole.
    uint64_t e = r.store->hot_epoch();
    r.store->hot_put_foreign("bkt", "k", e, meta_of(v1), v1);
    std::string got;
    REQUIRE(held("k", &got));
    CHECK(got == v1);
    CHECK(r.store->hot_bytes() > 0);

    // The owner's word drops it, and the next read keeps the new version.
    r.store->hot_invalidate("bkt", "k");
    CHECK_FALSE(held("k"));
    CHECK(r.store->hot_bytes() == 0);
    r.store->hot_put_foreign("bkt", "k", r.store->hot_epoch(), meta_of(v2), v2);
    REQUIRE(held("k", &got));
    CHECK(got == v2);

    // A read that began before the drop and ended after it may hold the version the drop replaced.
    e = r.store->hot_epoch();
    r.store->hot_invalidate("bkt", "k");
    r.store->hot_put_foreign("bkt", "k", e, meta_of(v1), v1);
    CHECK_FALSE(held("k"));

    // A drop of another key does not spoil the read of this one.
    e = r.store->hot_epoch();
    r.store->hot_invalidate("bkt", "other");
    r.store->hot_put_foreign("bkt", "k", e, meta_of(v2), v2);
    CHECK(held("k"));
    r.store->hot_invalidate("bkt", "k");

    // A read that outlasted more drops than are remembered is not trusted.
    e = r.store->hot_epoch();
    r.store->hot_invalidate("bkt", "k");
    for (int i = 0; i < 70; ++i)
        r.store->hot_invalidate("bkt", "filler" + std::to_string(i));
    r.store->hot_put_foreign("bkt", "k", e, meta_of(v1), v1);
    CHECK_FALSE(held("k"));

    // A bucket dropped and made again is every key's drop.
    e = r.store->hot_epoch();
    REQUIRE(r.drop_bucket("bkt") == st::ok);
    REQUIRE(r.make_bucket("bkt") == st::ok);
    r.store->hot_put_foreign("bkt", "k", e, meta_of(v1), v1);
    CHECK_FALSE(held("k"));
    // and a bucket that is not there keeps nothing
    e = r.store->hot_epoch();
    r.store->hot_put_foreign("nobkt", "k", e, meta_of(v1), v1);
    CHECK(r.store->hot_bytes() == 0);

    // The budget and the size cap hold for these as for the owner's.
    r.store->hot_put_foreign("bkt", "big", r.store->hot_epoch(), meta_of(std::string(60001, 'x')), std::string(60001, 'x'));
    CHECK_FALSE(held("big"));
    r.store->hot_put_foreign("bkt", "short", r.store->hot_epoch(), meta_of(v1), std::string_view(v1).substr(0, 10));
    CHECK_FALSE(held("short"));
}

TEST_CASE("the HTTP and XML dates agree with gmtime and strftime across leap days, centuries and millis")
{
    auto reference = [](int64_t ms, const char* fmt, bool frac)
    {
        const time_t s = static_cast<time_t>(ms / 1000);
        struct tm tm{};
        gmtime_r(&s, &tm);
        char buf[64];
        std::string out(buf, std::strftime(buf, sizeof buf, fmt, &tm));
        if (frac)
        {
            std::snprintf(buf, sizeof buf, ".%03dZ", static_cast<int>(ms % 1000));
            out += buf;
        }
        return out;
    };
    std::vector<int64_t> at = {0, 999, 1000, 86399999, 86400000, 951782400000, 951868799999, 951868800000,
                               4107542400000, 4107628800000, 1790467200123, 253402300799999};
    uint64_t x = 0x9e3779b97f4a7c15ull;
    for (int i = 0; i < 200000; ++i)
    {
        x ^= x << 13; x ^= x >> 7; x ^= x << 17;
        at.push_back(static_cast<int64_t>(x % 253402300800000ull));
    }
    size_t bad = 0;
    for (const int64_t ms : at)
    {
        const std::string h = http_date(ms), w = reference(ms, "%a, %d %b %Y %H:%M:%S GMT", false);
        const std::string i = iso8601(ms), v = reference(ms, "%Y-%m-%dT%H:%M:%S", true);
        if (h != w || i != v)
        {
            if (++bad <= 3)
                FAIL_CHECK(ms << ": " << h << " / " << w << ", " << i << " / " << v);
        }
    }
    CHECK(bad == 0);
}

namespace {

// The listing as it was written before it was built in place: a string per piece, joined.
std::string reference_escape(std::string_view in)
{
    std::string out;
    for (unsigned char c : in)
    {
        switch (c)
        {
            case '&':  out += "&amp;"; break;
            case '<':  out += "&lt;"; break;
            case '>':  out += "&gt;"; break;
            case '"':  out += "&quot;"; break;
            case '\'': out += "&apos;"; break;
            default:
                if (c < 0x20 && c != '\t' && c != '\n')
                {
                    char buf[12];
                    std::snprintf(buf, sizeof buf, "&#x%X;", c);
                    out += buf;
                }
                else
                    out.push_back(static_cast<char>(c));
        }
    }
    return out;
}

std::string reference_url_encode(std::string_view in)
{
    static constexpr char digits[] = "0123456789ABCDEF";
    std::string out;
    for (unsigned char c : in)
    {
        if (std::isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~' || c == '/')
            out.push_back(static_cast<char>(c));
        else
        {
            out.push_back('%');
            out.push_back(digits[c >> 4]);
            out.push_back(digits[c & 15]);
        }
    }
    return out;
}

std::string reference_list_xml(const list_render& r, const list_page& p)
{
    const auto enc = [&](std::string_view s)
    {
        return reference_escape(r.url_encode_keys ? reference_url_encode(s) : std::string(s));
    };
    std::string x(xml_decl);
    x += "<ListBucketResult xmlns=\"" + std::string(s3_xmlns) + "\">";
    x += "<Name>" + reference_escape(r.bucket) + "</Name>";
    // Version 1 gives its prefix back as asked, which is how botocore reads it.
    x += "<Prefix>" + (r.v2 ? enc(r.prefix) : reference_escape(r.prefix)) + "</Prefix>";
    if (r.v2)
    {
        if (!r.continuation_token.empty())
            x += "<ContinuationToken>" + reference_escape(r.continuation_token) + "</ContinuationToken>";
        if (p.truncated && !r.next_token.empty())
            x += "<NextContinuationToken>" + reference_escape(r.next_token) + "</NextContinuationToken>";
        x += "<KeyCount>" + std::to_string(p.objects.size() + p.prefixes.size()) + "</KeyCount>";
    }
    else
        x += "<Marker>" + enc(r.marker) + "</Marker>";
    x += "<MaxKeys>" + std::to_string(r.max_keys) + "</MaxKeys>";
    if (!r.delimiter.empty())
        x += "<Delimiter>" + enc(r.delimiter) + "</Delimiter>";
    if (r.url_encode_keys)
        x += "<EncodingType>url</EncodingType>";
    x += std::string("<IsTruncated>") + (p.truncated ? "true" : "false") + "</IsTruncated>";
    if (!r.v2 && p.truncated && !r.delimiter.empty() && !r.next_marker.empty())
        x += "<NextMarker>" + enc(r.next_marker) + "</NextMarker>";
    if (r.v2 && !r.start_after.empty())
        x += "<StartAfter>" + enc(r.start_after) + "</StartAfter>";
    for (const list_entry& e : p.objects)
    {
        x += "<Contents><Key>" + enc(e.key) + "</Key><LastModified>" + iso8601(e.meta.mtime_ms) +
             "</LastModified><ETag>" + quoted_etag(e.meta) + "</ETag><Size>" +
             std::to_string(e.meta.size) + "</Size>";
        if (!r.v2 || r.fetch_owner)
            x += "<Owner><ID>" + reference_escape(r.owner_id) + "</ID><DisplayName>" +
                 reference_escape(r.owner_name) + "</DisplayName></Owner>";
        x += "<StorageClass>STANDARD</StorageClass></Contents>";
    }
    for (const std::string& c : p.prefixes)
        x += "<CommonPrefixes><Prefix>" + enc(c) + "</Prefix></CommonPrefixes>";
    x += "</ListBucketResult>";
    return x;
}

}   // namespace

TEST_CASE("a listing built in place is the listing built by joining pieces, for every byte a key can hold")
{
    uint64_t x = 0x2545f4914f6cdd1dull;
    const auto next = [&]
    {
        x ^= x << 13; x ^= x >> 7; x ^= x << 17;
        return x;
    };
    // Every byte value is in the alphabet, so the escapes, the percent forms and the
    // control characters all meet a run of plain bytes on both sides.
    const auto text = [&](size_t max)
    {
        std::string s;
        const size_t n = next() % (max + 1);
        for (size_t i = 0; i < n; ++i)
            s.push_back(next() % 3 ? static_cast<char>('a' + next() % 26) : static_cast<char>(next() % 256));
        return s;
    };

    size_t bad = 0;
    for (int round = 0; round < 3000; ++round)
    {
        list_page page;
        const size_t objects = next() % 6, prefixes = next() % 4;
        for (size_t i = 0; i < objects; ++i)
        {
            list_entry e;
            e.key = text(40);
            e.meta.size     = next() % 4 ? next() % 100000 : next();
            e.meta.mtime_ms = static_cast<int64_t>(next() % 253402300800000ull);
            for (auto& b : e.meta.md5)
                b = static_cast<uint8_t>(next());
            e.meta.parts = next() % 3 ? 0 : static_cast<uint32_t>(next() % 10000);
            page.objects.push_back(std::move(e));
        }
        for (size_t i = 0; i < prefixes; ++i)
            page.prefixes.push_back(text(20));
        page.truncated = next() % 2;

        const std::string bucket = text(12), prefix = text(10), delim = text(3), start = text(10),
                          token = text(10), next_token = text(10), marker = text(10), next_marker = text(10);
        list_render r;
        r.bucket             = bucket;
        r.prefix             = prefix;
        r.delimiter          = delim;
        r.start_after        = start;
        r.continuation_token = token;
        r.next_token         = next_token;
        r.marker             = marker;
        r.next_marker        = next_marker;
        r.max_keys           = next() % 1001;
        r.url_encode_keys    = next() % 2;
        r.fetch_owner        = next() % 2;
        r.v2                 = next() % 2;
        r.owner_id           = next() % 2 ? "socketley" : "o<w&ner";
        r.owner_name         = next() % 2 ? "M. Tester" : "dis<p&lay";

        const std::string want = reference_list_xml(r, page), got = list_xml(r, page);
        if (want != got && ++bad <= 2)
            FAIL_CHECK("round " << round << "\nwant " << want << "\ngot  " << got);
    }
    CHECK(bad == 0);

    // The escape and the url encoder on their own, appended to text already there.
    size_t off = 0;
    for (int i = 0; i < 20000; ++i)
    {
        const std::string s = text(64);
        std::string a = "<", b = "<";
        xml_escape_to(a, s);
        b += reference_escape(s);
        std::string u = "%", v = "%";
        url_encode_to(u, s);
        v += reference_url_encode(s);
        if (a != b || u != v)
            ++off;
    }
    CHECK(off == 0);
}

TEST_CASE("a listing rendered while the index is walked is the listing rendered from the page")
{
    tmpdir d;
    rig r(d.path);
    REQUIRE(r.make_bucket("bkt") == st::ok);
    for (const char* k : {"a", "b/1", "b/2", "b/sub/x", "c", "d/1", "e", "photos/2020/a.jpg",
                          "photos/2020/b.jpg", "photos/2021/c.jpg", "photos/index.html", "z&<>'\"", "z\x01y"})
        REQUIRE(r.put("bkt", k, k).status == st::ok);

    size_t compared = 0;
    for (const char* prefix : {"", "b/", "photos/", "photos/2020/", "nothing"})
        for (const char* delimiter : {"", "/"})
            for (const char* after : {"", "b/2", "c", "photos/"})
                for (const size_t max_keys : {size_t{0}, size_t{1}, size_t{2}, size_t{5}, size_t{1000}})
                    for (const bool v2 : {false, true})
                        for (const bool encode : {false, true})
                        {
                            list_query q;
                            q.prefix      = prefix;
                            q.delimiter   = delimiter;
                            q.start_after = after;
                            q.max_keys    = max_keys;

                            list_page page;
                            REQUIRE(r.store->list("bkt", q, page) == st::ok);

                            list_render lr;
                            lr.bucket          = "bkt";
                            lr.prefix          = prefix;
                            lr.delimiter       = delimiter;
                            lr.max_keys        = max_keys;
                            lr.url_encode_keys = encode;
                            lr.v2              = v2;
                            lr.owner_id        = "socketley";
                            lr.owner_name      = "socketley";

                            list_xml_writer walk(lr);
                            REQUIRE(r.store->list_walk("bkt", q, walk) == st::ok);

                            // What the S3 handler says about where the page ends, from the page and from the walk.
                            const std::string* last = nullptr;
                            if (!page.objects.empty())
                                last = &page.objects.back().key;
                            if (!page.prefixes.empty() && (!last || page.prefixes.back() > *last))
                                last = &page.prefixes.back();
                            if (last)
                                CHECK((walk.last_named() && *walk.last_named() == *last));
                            else
                                CHECK(walk.last_named() == nullptr);
                            CHECK(walk.is_truncated() == page.truncated);
                            if (page.truncated)
                                CHECK(walk.resume_at() == page.resume_at);

                            CHECK(walk.finish() == list_xml(lr, page));
                            ++compared;
                        }
    CHECK(compared == 5 * 2 * 4 * 5 * 2 * 2);
}

// ─── Pooled files: answered at the rename, rolled forward after a crash ────

TEST_CASE("a plain put takes a pooled file and is answered before its directories are synced")
{
    files_only f;
    tmpdir d;
    rig r(d.path);
    r.plain = true;
    REQUIRE(r.make_bucket("bkt") == st::ok);
    // The first finds the pool empty and has it made; its files join once pool/ is synced.
    REQUIRE(r.put("bkt", "first", "v").status == st::ok);
    REQUIRE(r.until([&] { return !r.store->busy() && count_pool_files(d.path, "bkt") > 0; }));
    r.settle();
    const size_t pooled = count_pool_files(d.path, "bkt");
    CHECK(pooled >= 8);

    st why = st::ok;
    auto op = r.store->begin_put("bkt", "k", {}, 5, true, why, true);
    REQUIRE(op);
    REQUIRE(op->append("hello", 5) == 5);
    bool fired = false, busy_at_answer = false;
    op->finish(nullptr, [&](put_result res)
    {
        CHECK(res.status == st::ok);
        busy_at_answer = r.store->working();
        fired = true;
    });
    REQUIRE(r.until([&] { return fired; }));
    // The syncs of data/<leaf> and pool/ are still owed when the answer goes.
    CHECK(busy_at_answer);
    CHECK(count_pool_files(d.path, "bkt") == pooled - 1);
    REQUIRE(r.until([&] { return !r.store->working(); }));
    std::string got;
    REQUIRE(r.get("bkt", "k", got) == st::ok);
    CHECK(got == "hello");
    r.store->close(true);
}

TEST_CASE("a put with a condition or a committer never takes a pooled file")
{
    files_only f;
    tmpdir d;
    rig r(d.path);
    r.plain = true;
    REQUIRE(r.make_bucket("bkt") == st::ok);
    REQUIRE(r.put("bkt", "first", "v").status == st::ok);
    REQUIRE(r.until([&] { return !r.store->busy() && count_pool_files(d.path, "bkt") > 0; }));
    r.settle();
    // A caller that marks a pooled put conditional afterwards is refused rather than rolled forward.
    st why = st::ok;
    const size_t pool_before = count_pool_files(d.path, "bkt");
    auto op = r.store->begin_put("bkt", "k", {}, 1, true, why, true);
    REQUIRE(op);
    op->set_create_only(true);
    CHECK(op->failed());
    op->abort();
    r.settle();
    // The file it took is let go, never rolled forward: one fewer in pool/ and no "k".
    CHECK(count_pool_files(d.path, "bkt") == pool_before - 1);
    std::string none;
    CHECK(r.get("bkt", "k", none) == st::no_such_key);
    // And one that says so at the start writes to a file of its own.
    r.settle();
    const size_t pooled = count_pool_files(d.path, "bkt");
    auto op2 = r.store->begin_put("bkt", "k2", {}, 1, true, why, false);
    REQUIRE(op2);
    op2->set_create_only(true);
    CHECK_FALSE(op2->failed());
    CHECK(count_pool_files(d.path, "bkt") == pooled);
    op2->abort();
    r.settle();
}

namespace {

// What a crash can leave of an answered pooled put: the new object still under
// its pool name, and the object it replaced still at the key's path.
struct lost_rename
{
    std::string v1, v2, pool_name;
};

lost_rename stage_lost_rename(const std::string& dir, bool clean_stop)
{
    lost_rename s;
    s.v1 = pattern(3000, 1);
    s.v2 = pattern(5000, 2);
    rig r(dir);
    r.plain = true;
    REQUIRE(r.make_bucket("bkt") == st::ok);
    REQUIRE(r.put("bkt", "key", s.v1).status == st::ok);
    REQUIRE(r.until([&] { return !r.store->busy(); }));
    const std::string file_v1 = slurp(data_path(dir, "bkt", "key"));
    REQUIRE(r.put("bkt", "key", s.v2).status == st::ok);
    REQUIRE(r.until([&] { return !r.store->busy(); }));
    r.store->close(clean_stop);
    s.pool_name = "0.00000000000000000000000000000001";
    stdfs::rename(data_path(dir, "bkt", "key"), dir + "/bkt/pool/" + s.pool_name);
    spill(data_path(dir, "bkt", "key"), file_v1);
    return s;
}

}   // namespace

TEST_CASE("an answered pooled put whose rename a crash took is rolled forward by the next start")
{
    files_only f;
    for (const bool clean : {false, true})
    {
        INFO("clean stop " << clean);
        tmpdir d;
        const lost_rename s = stage_lost_rename(d.path, clean);
        rig again(d.path);
        CHECK(again.report.rolled_forward == 1);
        std::string got;
        REQUIRE(again.get("bkt", "key", got) == st::ok);
        CHECK(got == s.v2);
        // And the index names the version that was rolled forward.
        const object_meta* idx = again.store->find("bkt", "key");
        REQUIRE(idx != nullptr);
        CHECK(idx->md5 == md5_of(s.v2));
        CHECK(idx->size == s.v2.size());
        CHECK(count_pool_files(d.path, "bkt") == 0);
    }
}

TEST_CASE("a pooled file that is not whole is removed and never replaces the object")
{
    files_only f;
    for (int variant = 0; variant < 3; ++variant)
    {
        INFO("variant " << variant);
        tmpdir d;
        const lost_rename s = stage_lost_rename(d.path, false);
        const std::string p = d.path + "/bkt/pool/" + s.pool_name;
        std::string f = slurp(p);
        if (variant == 0)
            f[f.size() - 100] ^= 1;          // a page of the body that never reached the disk
        else if (variant == 1)
            f.resize(f.size() - 1);          // cut short
        else
            f = std::string(f.size(), '\0'); // nothing but the length
        spill(p, f);
        rig again(d.path);
        CHECK(again.report.rolled_forward == 0);
        std::string got;
        REQUIRE(again.get("bkt", "key", got) == st::ok);
        CHECK(got == s.v1);
        CHECK(count_pool_files(d.path, "bkt") == 0);
    }
}

TEST_CASE("a whole pooled file of a key another shard owns is left to that shard")
{
    tmpdir d;
    std::string key;
    {
        rig r(d.path);
        REQUIRE(r.make_bucket("bkt") == st::ok);
        r.store->close(true);
    }
    // A key shard 1 of two owns, written by a single-shard run whose rename a crash took.
    {
        rig probe(d.path, 4096, 0, 0, 0, 2);
        for (int i = 0; key.empty(); ++i)
            if (probe.store->owner_of("bkt", "k" + std::to_string(i)) == 1)
                key = "k" + std::to_string(i);
        probe.store->close(true);
    }
    object_meta m;
    m.size = 4;
    m.md5  = md5_of("body");
    const std::string pool_name = "0.00000000000000000000000000000002";
    stdfs::create_directories(d.path + "/bkt/pool");
    spill(d.path + "/bkt/pool/" + pool_name, encode_object_header(key, m) + "body");
    {
        rig s0(d.path, 4096, 0, 0, 0, 2);
        CHECK(s0.report.rolled_forward == 0);
        CHECK(stdfs::exists(d.path + "/bkt/pool/" + pool_name));
    }
    rig s1(d.path, 4096, 0, 0, 1, 2);
    CHECK(s1.report.rolled_forward == 1);
    CHECK(s1.store->find("bkt", key) != nullptr);
    CHECK_FALSE(stdfs::exists(d.path + "/bkt/pool/" + pool_name));
}

TEST_CASE("a pooled file rolled forward on a start that trusts its journal is still indexed")
{
    tmpdir d;
    {
        rig r(d.path);
        REQUIRE(r.make_bucket("bkt") == st::ok);
        REQUIRE(r.put("bkt", "old", "o").status == st::ok);
        r.store->close(true);
    }
    // A whole pooled file its journal never heard of, beside the marker of a clean stop.
    object_meta m;
    m.size = 4;
    m.md5  = md5_of("body");
    stdfs::create_directories(d.path + "/bkt/pool");
    spill(d.path + "/bkt/pool/0.00000000000000000000000000000004", encode_object_header("new", m) + "body");
    REQUIRE(stdfs::exists(d.path + "/.clean.0"));

    rig again(d.path);
    CHECK(again.report.clean_start);
    CHECK(again.report.rolled_forward == 1);
    CHECK(again.store->find("bkt", "new") != nullptr);
    CHECK(again.store->find("bkt", "old") != nullptr);
    std::string got;
    REQUIRE(again.get("bkt", "new", got) == st::ok);
    CHECK(got == "body");
}

TEST_CASE("a new pooled put whose rename and journal record a crash both took is in the index after the next start")
{
    files_only f;
    tmpdir d;
    const std::string v = pattern(2000, 7);
    std::string journal;
    {
        rig r(d.path);
        r.plain = true;
        for (const char* b : {"bkt", "other"})
        {
            REQUIRE(r.make_bucket(b) == st::ok);
            REQUIRE(r.put(b, "old", "o").status == st::ok);
        }
        REQUIRE(r.put("bkt", "gone", "g").status == st::ok);
        REQUIRE(r.until([&] { return !r.store->busy(); }));
        r.store->close(true);
        journal = slurp(journal_path(d.path, "bkt"));
    }
    {
        rig r(d.path);
        r.plain = true;
        REQUIRE(r.put("bkt", "new", v).status == st::ok);
        REQUIRE(r.del("bkt", "gone") == st::ok);
        REQUIRE(r.until([&] { return !r.store->busy(); }));
    }
    // The record of each comes after its syncs, so a crash may leave neither
    // record, and the new object's file still in pool/ under the name it was taken by.
    spill(journal_path(d.path, "bkt"), journal);
    stdfs::create_directories(d.path + "/bkt/pool");
    stdfs::rename(data_path(d.path, "bkt", "new"), d.path + "/bkt/pool/0.00000000000000000000000000000003");
    REQUIRE_FALSE(stdfs::exists(d.path + "/.clean.0"));

    rig again(d.path);
    CHECK_FALSE(again.report.clean_start);
    CHECK(again.report.rolled_forward == 1);
    CHECK(again.report.dropped == 1);
    const object_meta* m = again.store->find("bkt", "new");
    REQUIRE(m != nullptr);
    CHECK(m->md5 == md5_of(v));
    CHECK(again.store->find("bkt", "gone") == nullptr);
    CHECK(again.store->find("bkt", "old") != nullptr);
    CHECK(again.store->find("other", "old") != nullptr);
    list_page p;
    REQUIRE(again.store->list("bkt", {}, p) == st::ok);
    CHECK(keys_of(p) == std::vector<std::string>{"new", "old"});
}

TEST_CASE("the next operation on a key waits until the pooled put before it is synced")
{
    files_only f;
    tmpdir d;
    rig r(d.path);
    r.plain = true;
    REQUIRE(r.make_bucket("bkt") == st::ok);
    REQUIRE(r.put("bkt", "first", "v").status == st::ok);
    REQUIRE(r.until([&] { return !r.store->busy() && count_pool_files(d.path, "bkt") >= 16; }));
    r.settle();
    // Eight takes leave the pool above the mark that makes more, so no other sync is counted.
    for (int i = 0; i < 8; ++i)
    {
        INFO("round " << i);
        const std::string key = "k" + std::to_string(i);
        st why = st::ok;
        auto op = r.store->begin_put("bkt", key, {}, 1, true, why, true);
        REQUIRE(op);
        REQUIRE(op->append("x", 1) == 1);
        uint64_t at_answer = 0;
        bool answered = false, deleted = false, early = false;
        op->finish(nullptr, [&](put_result res)
        {
            REQUIRE(res.status == st::ok);
            at_answer = r.store->totals().fsyncs;
            answered  = true;
            r.store->remove("bkt", key, [&](st s, bool)
            {
                CHECK(s == st::ok);
                deleted = true;
            });
        });
        // Watched a completion at a time: the object's file must outlive the put's
        // data/<leaf> and pool/ syncs, since a delete let in at the answer races them
        // and a crash could then roll the put forward over it.
        REQUIRE(r.until([&]
        {
            if (answered && r.store->totals().fsyncs < at_answer + 2 && !stdfs::exists(data_path(d.path, "bkt", key)))
                early = true;
            return deleted && !r.store->working();
        }));
        CHECK_FALSE(early);
    }
}

TEST_CASE("the version a writer put in a body's header stands unless a newer one of the key was committed first")
{
    tmpdir d;
    rig r(d.path);
    REQUIRE(r.make_bucket("bkt") == st::ok);
    r.set_doc(bucket_doc::versioning, "bkt", "<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>");
    REQUIRE(r.put("bkt", "k", "first").status == st::ok);
    // A body written to tmp/ with the version given, handed to the commit as a landing shard hands it.
    auto commit = [&](uint64_t seq, std::string& id)
    {
        char hex[17];
        std::snprintf(hex, sizeof hex, "%016llx", static_cast<unsigned long long>(seq));
        id = std::string(hex) + "0123456789abcdef";
        object_meta m;
        m.size     = 4;
        m.md5      = md5_of("body");
        m.mtime_ms = static_cast<int64_t>(r.store->now_ms());
        set_version_extra(m, version_tag{seq, id, false});
        commit_request req;
        req.bucket   = "bkt";
        req.key      = "k";
        req.tmp_name = r.store->tmp_name();
        req.meta     = m;
        spill(d.path + "/bkt/tmp/" + req.tmp_name, encode_object_header("k", m) + "body");
        put_result out;
        bool done = false;
        r.store->commit(std::move(req), [&](put_result p) { out = std::move(p); done = true; });
        REQUIRE(r.until([&] { return done; }));
        return out;
    };
    auto on_disk = [&]
    {
        std::string body;
        object_meta m;
        REQUIRE(r.get("bkt", "k", body, &m) == st::ok);
        CHECK(body == "body");
        return version_of(m).id;
    };
    const uint64_t newest = version_of(*r.store->find("bkt", "k")).seq;

    // Older than the key's newest, as a writer whose sync ended after a later one's leaves it: the owner gives another.
    std::string stale_id;
    const put_result stale = commit(newest - 1, stale_id);
    REQUIRE(stale.status == st::ok);
    CHECK(version_of(stale.meta).id != stale_id);
    CHECK(version_of(stale.meta).seq > newest);
    CHECK(on_disk() == version_of(stale.meta).id);

    // Newer than every version the key has: kept as the writer wrote it.
    std::string fresh_id;
    const put_result fresh = commit(version_of(stale.meta).seq + 1000, fresh_id);
    REQUIRE(fresh.status == st::ok);
    CHECK(version_of(fresh.meta).id == fresh_id);
    CHECK(on_disk() == fresh_id);

    // Written while the bucket was Enabled, committed by an owner that missed the change to Suspended and settles
    // it from the file first: the version is the null one the file says, not the id the writer chose.
    r.store->doubt_doc(bucket_doc::versioning, "bkt", 7);
    spill(d.path + "/bkt/versioning", "<VersioningConfiguration><Status>Suspended</Status></VersioningConfiguration>");
    std::string enabled_id;
    const put_result settled = commit(version_of(fresh.meta).seq + 1000, enabled_id);
    REQUIRE(settled.status == st::ok);
    CHECK(r.store->bucket_versioning("bkt") == versioning::suspended);
    CHECK(version_of(settled.meta).id == "null");
    CHECK(on_disk() == "null");
}

TEST_CASE("a versioned bucket's journal holds every version through a compaction, and a clean start reads no file")
{
    tmpdir d;
    using entry = std::tuple<std::string, std::string, bool, std::string>;
    auto listing = [](rig& r)
    {
        version_page p;
        version_query q;
        REQUIRE(r.store->list_versions("bkt", q, p) == st::ok);
        std::vector<entry> out;
        for (const version_item& i : p.items)
            out.emplace_back(i.key, version_of(i.meta).id, i.latest, is_delete_marker(i.meta) ? "" : i.meta.etag());
        return out;
    };
    auto purge = [](rig& r, const std::string& key, const std::string& id)
    {
        bool fired = false;
        r.store->remove_version("bkt", key, id, [&](remove_result rr) { CHECK(rr.status == st::ok); fired = true; });
        REQUIRE(r.until([&] { return fired; }));
    };
    std::vector<entry> before;
    {
        rig r(d.path, /*compact_floor=*/16);
        r.plain = true;
        REQUIRE(r.make_bucket("bkt") == st::ok);
        r.set_doc(bucket_doc::versioning, "bkt",
                  "<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>");
        std::vector<std::string> ids;
        for (int i = 0; i < 12; ++i)
        {
            const put_result p = r.put("bkt", "a", "a" + std::to_string(i));
            REQUIRE(p.status == st::ok);
            ids.push_back(version_of(p.meta).id);
        }
        REQUIRE(r.put("bkt", "b", "b").status == st::ok);
        REQUIRE(r.put("bkt", "c", "c").status == st::ok);
        REQUIRE(r.del("bkt", "c") == st::ok);
        // Removed for good: garbage enough for a compaction, which must carry the versions left.
        for (size_t i = 1; i < 10; ++i)
            purge(r, "a", ids[i]);
        r.settle();
        CHECK(r.store->totals().compactions >= 1);
        before = listing(r);
        // The latest of a and the two left behind it, b, and c's marker in front of its one version.
        REQUIRE(before.size() == 6);
        r.store->close(true);
    }
    {
        rig r(d.path, 16);
        CHECK(r.report.clean_start);
        CHECK(r.report.files_read == 0);
        CHECK(listing(r) == before);
        std::string got;
        REQUIRE(r.get("bkt", "a", got) == st::ok);
        CHECK(got == "a11");
        // Stopped without its marker, as a crash leaves it.
        r.store->close(false);
    }
    const std::string journal = slurp(journal_path(d.path, "bkt"));
    rig r(d.path, 16);
    CHECK_FALSE(r.report.clean_start);
    // The latest of a and of b, c's marker, a's two versions behind its latest and c's behind its marker.
    CHECK(r.report.files_read == 6);
    CHECK(listing(r) == before);
    // The files said what the journal did, so it was not written again.
    CHECK(slurp(journal_path(d.path, "bkt")) == journal);
}

// ─── Server-side encryption ─────────────────────────────────────────────────

namespace {

// A record and a seal for a new object under `kek`, as the S3 layer makes them.
object_meta sealed_meta(const sse_key& kek, sse_seal_spec& seal, sse_mode mode = sse_mode::s3, bool per_part = false)
{
    sse_record rec;
    rec.mode     = mode;
    rec.per_part = per_part;
    rec.kid      = sse_key_id(kek);
    seal.key         = sse_random_key();
    seal.opaque_etag = mode == sse_mode::c;
    REQUIRE(sse_wrap(kek, seal.key, rec.wrapped));
    object_meta m;
    m.extra.emplace_back(std::string(sse_extra), encode_sse(rec));
    return m;
}

// A stream of `plain` sealed as part `stream`, in `version`, closed at its end.
std::string sealed_stream(const sse_key& key, const std::string& plain, uint32_t stream = 0,
                          uint8_t version = sse_format)
{
    std::string out(sse_stored_len(plain.size(), version), '\0');
    REQUIRE(sse_seal(key, version, stream, 0, plain.data(), plain.size(), true, out.data()));
    return out;
}

}   // namespace

TEST_CASE("a version 2 stream ends in a short chunk, empty when its length is whole chunks")
{
    CHECK(sse_stored_len(0, sse_format) == sse_overhead);
    CHECK(sse_stored_len(1, sse_format) == 1 + sse_overhead);
    CHECK(sse_stored_len(sse_chunk - 1, sse_format) == sse_chunk - 1 + sse_overhead);
    CHECK(sse_stored_len(sse_chunk, sse_format) == sse_chunk + 2 * sse_overhead);
    CHECK(sse_stored_len(sse_chunk + 1, sse_format) == sse_chunk + 1 + 2 * sse_overhead);
    // Version 1 has no chunk to spare for its end.
    CHECK(sse_stored_len(0, sse_format_v1) == 0);
    CHECK(sse_stored_len(sse_chunk, sse_format_v1) == sse_chunk + sse_overhead);
}

TEST_CASE("a sealed chunk opens only as the chunk of the stream it was sealed as, and a flipped bit fails it")
{
    const sse_key key = sse_random_key();
    const std::string plain = pattern(3 * sse_chunk + 777, 3);
    std::string sealed(sse_stored_len(plain.size(), sse_format), '\0');
    REQUIRE(sse_seal(key, sse_format, 7, 5, plain.data(), plain.size(), true, sealed.data()));
    CHECK(sealed.find(plain.substr(1000, 64)) == std::string::npos);

    std::vector<sse_layout::chunk> chunks(4);
    for (uint64_t i = 0; i < 4; ++i)
    {
        chunks[i].stream    = 7;
        chunks[i].index     = 5 + i;
        chunks[i].last      = i == 3;
        chunks[i].plain_len = i == 3 ? 777 : sse_chunk;
    }
    std::string back(plain.size(), '\0');
    REQUIRE(sse_open(key, sse_format, chunks.data(), chunks.size(), sealed.data(), back.data()));
    CHECK(back == plain);

    CHECK_FALSE(sse_open(sse_random_key(), sse_format, chunks.data(), chunks.size(), sealed.data(), back.data()));
    auto fails_as = [&](auto bend)
    {
        std::vector<sse_layout::chunk> other = chunks;
        bend(other);
        return !sse_open(key, sse_format, other.data(), other.size(), sealed.data(), back.data());
    };
    // Another index, another part, a chunk taken for the stream's end and the end taken for a middle all fail.
    CHECK(fails_as([](auto& v) { v[0].index = 6; }));
    CHECK(fails_as([](auto& v) { v[1].stream = 8; }));
    CHECK(fails_as([](auto& v) { v[2].last = true; }));
    CHECK(fails_as([](auto& v) { v[3].last = false; }));
    // A version 2 chunk is not a version 1 one, so a record set back to 1 opens nothing.
    CHECK_FALSE(sse_open(key, sse_format_v1, chunks.data(), chunks.size(), sealed.data(), back.data()));
    std::string flipped = sealed;
    flipped[sse_chunk + sse_overhead + 100] ^= 1;
    CHECK_FALSE(sse_open(key, sse_format, chunks.data(), chunks.size(), flipped.data(), back.data()));

    // Nonces are drawn per chunk, so one plaintext sealed twice is two ciphertexts.
    std::string again(sealed.size(), '\0');
    REQUIRE(sse_seal(key, sse_format, 7, 5, plain.data(), plain.size(), true, again.data()));
    CHECK(again != sealed);

    // A version 1 stream, as objects written before were, opens by its index alone.
    std::string v1(sse_stored_len(plain.size(), sse_format_v1), '\0');
    REQUIRE(sse_seal(key, sse_format_v1, 0, 5, plain.data(), plain.size(), true, v1.data()));
    for (auto& c : chunks)
        c.stream = 0, c.last = false;
    REQUIRE(sse_open(key, sse_format_v1, chunks.data(), chunks.size(), v1.data(), back.data()));
    CHECK(back == plain);
}

TEST_CASE("a data key unwraps only under the key and the part list that wrapped it, and a record decodes only whole")
{
    const sse_key master = sse_random_key();
    const sse_key data   = sse_random_key();
    std::string wrapped;
    REQUIRE(sse_wrap(master, data, wrapped));
    CHECK(wrapped.size() == sse_wrapped_bytes);
    sse_key out{};
    REQUIRE(sse_unwrap(master, wrapped, out));
    CHECK(out == data);
    CHECK_FALSE(sse_unwrap(sse_random_key(), wrapped, out));
    CHECK_FALSE(sse_unwrap(master, wrapped, out, sse_format_v1));
    std::string bent = wrapped;
    bent[20] ^= 0x40;
    CHECK_FALSE(sse_unwrap(master, bent, out));

    sse_digest parts{};
    parts[0] = 1;
    std::string bound;
    REQUIRE(sse_wrap(master, data, bound, sse_format, &parts));
    REQUIRE(sse_unwrap(master, bound, out, sse_format, &parts));
    CHECK(out == data);
    sse_digest other = parts;
    other[31] = 1;
    CHECK_FALSE(sse_unwrap(master, bound, out, sse_format, &other));
    CHECK_FALSE(sse_unwrap(master, bound, out));
    CHECK_FALSE(sse_unwrap(master, wrapped, out, sse_format, &parts));

    // An SSE-C upload's wrap is neither a plain one nor a bound one, so a completed object cannot pass it off as either.
    std::string upload;
    REQUIRE(sse_wrap(master, data, upload, sse_format, nullptr, true));
    REQUIRE(sse_unwrap(master, upload, out, sse_format, nullptr, true));
    CHECK(out == data);
    CHECK_FALSE(sse_unwrap(master, upload, out));
    CHECK_FALSE(sse_unwrap(master, upload, out, sse_format, &parts));
    CHECK_FALSE(sse_unwrap(master, wrapped, out, sse_format, nullptr, true));

    // The part list MAC is under a key of its own, and moves with the record and with the list.
    const sse_key mac_key = sse_parts_mac_key(master);
    CHECK(mac_key != master);
    CHECK(mac_key == sse_parts_mac_key(master));
    const sse_digest mac = sse_parts_mac(mac_key, "2;c;65536;p;00000000;x", parts);
    CHECK(mac == sse_parts_mac(mac_key, "2;c;65536;p;00000000;x", parts));
    CHECK(mac != sse_parts_mac(mac_key, "2;c;65536;p;00000000;y", parts));
    CHECK(mac != sse_parts_mac(mac_key, "2;c;65536;p;00000000;x", other));
    CHECK(mac != sse_parts_mac(sse_parts_mac_key(sse_random_key()), "2;c;65536;p;00000000;x", parts));
    std::array<uint8_t, 4> kid{};
    sse_digest got{};
    REQUIRE(decode_parts_mac(encode_parts_mac(sse_key_id(master), mac), kid, got));
    CHECK((kid == sse_key_id(master) && got == mac));
    CHECK_FALSE(decode_parts_mac(encode_parts_mac(kid, mac).substr(1), kid, got));
    CHECK_FALSE(decode_parts_mac(std::string(8, '0') + ":" + std::string(64, '0'), kid, got));

    sse_record r;
    r.mode     = sse_mode::c;
    r.per_part = true;
    r.kid      = sse_key_id(master);
    r.wrapped  = wrapped;
    const std::string text = encode_sse(r);
    CHECK(text.starts_with("2;c;65536;p;"));
    sse_record back;
    REQUIRE(decode_sse(text, back));
    CHECK((back.version == sse_format && back.mode == sse_mode::c && back.per_part && back.kid == r.kid &&
           back.wrapped == wrapped));
    REQUIRE(decode_sse("1" + text.substr(1), back));
    CHECK(back.version == sse_format_v1);
    for (const std::string& bad : {text.substr(0, text.size() - 1), "3" + text.substr(1), text + ";x",
                                   std::string("2;s3;4096;o;00000000;") + text.substr(text.rfind(';') + 1)})
        CHECK_FALSE(decode_sse(bad, back));
}

TEST_CASE("the chunks of a multipart object are found at each part's own offsets, under its own number")
{
    sse_seal_spec seal;
    object_meta m = sealed_meta(sse_random_key(), seal, sse_mode::s3, true);
    const uint64_t part = 5u << 20;
    m.size  = 2 * part + 1000;
    m.parts = 3;
    m.extra.emplace_back(std::string(part_sizes_extra), std::to_string(part));
    const uint64_t one = sse_stored_len(part, sse_format);
    sse_layout l;
    REQUIRE(l.init(m));
    CHECK(l.stored() == 2 * one + sse_stored_len(1000, sse_format));
    CHECK(stored_size(m) == l.stored());
    const sse_layout::chunk c = l.at(part + 70000);
    CHECK((c.stream == 2 && c.index == 1 && !c.last));
    CHECK(c.plain_off == part + sse_chunk);
    CHECK(c.cipher_off == one + sse_chunk + sse_overhead);
    const sse_layout::chunk last = l.at(m.size - 1);
    CHECK((last.stream == 3 && last.index == 0 && last.last && last.plain_len == 1000 && last.cipher_off == 2 * one));
    // Part 1 is whole chunks, so the chunk after its last byte is the empty one that ends it.
    sse_layout::chunk end = l.at(part - 1);
    REQUIRE(l.next(end));
    CHECK((end.stream == 1 && end.last && end.plain_len == 0 && end.cipher_off == one - sse_overhead));
    REQUIRE(l.next(end));
    CHECK((end.stream == 2 && end.index == 0 && end.cipher_off == one));
    const sse_digest d123 = l.parts_digest();

    // Parts uploaded as 2, 5 and 6 are sealed as those, and a list that names them binds the key to other bytes.
    m.extra.emplace_back(std::string(part_numbers_extra), "2,5-6");
    REQUIRE(l.init(m));
    CHECK(l.at(0).stream == 2);
    CHECK(l.at(part).stream == 5);
    CHECK(l.at(m.size - 1).stream == 6);
    CHECK(l.parts_digest() != d123);
    for (const char* bad : {"2,5", "2,5-7", "5,2-3", "0-2", "1,,2", "1-2,"})
    {
        m.extra.back().second = bad;
        CHECK_FALSE(l.init(m));
    }
    m.extra.pop_back();

    // Unequal parts, listed one by one, and a list that does not add up locates nothing.
    m.extra.back().second = std::to_string(part) + "," + std::to_string(part - 3) + ",1003";
    REQUIRE(l.init(m));
    CHECK(l.at(2 * part - 3).plain_off == 2 * part - 3);
    CHECK(l.at(2 * part - 3).cipher_off == one + sse_stored_len(part - 3, sse_format));
    m.extra.back().second = std::to_string(part) + ",1,2";
    CHECK_FALSE(l.init(m));
    CHECK(stored_size(m) == UINT64_MAX);
    m.extra.pop_back();
    CHECK_FALSE(l.init(m));
}

TEST_CASE("a sealed body whose header was cut short at a chunk boundary, or whose parts were swapped, does not open")
{
    const sse_key key = sse_random_key();
    sse_seal_spec seal;
    object_meta m = sealed_meta(sse_random_key(), seal);
    const std::string body = pattern(3 * sse_chunk, 21);
    const std::string stored = sealed_stream(seal.key, body);
    m.size = body.size();
    std::string back;
    REQUIRE(sse_open_body(m, seal.key, stored, back));
    CHECK(back == body);
    // Every boundary a header could be cut back to, the empty object included, fails on the chunk that should end it.
    for (uint64_t cut : {uint64_t{0}, uint64_t{sse_chunk}, uint64_t{2 * sse_chunk}, uint64_t{2 * sse_chunk + 5}})
    {
        INFO("cut to " << cut);
        m.size = cut;
        CHECK_FALSE(sse_open_body(m, seal.key, stored, back));
    }

    // Two parts of one upload, under one key: chunk 0 of each swapped is caught by the part number.
    object_meta mp = sealed_meta(key, seal, sse_mode::s3, true);
    const std::string p1 = pattern(sse_chunk + 10, 1), p2 = pattern(sse_chunk + 10, 2);
    const std::string s1 = sealed_stream(seal.key, p1, 1), s2 = sealed_stream(seal.key, p2, 2);
    mp.size  = p1.size() + p2.size();
    mp.parts = 2;
    mp.extra.emplace_back(std::string(part_sizes_extra), std::to_string(p1.size()));
    REQUIRE(sse_open_body(mp, seal.key, s1 + s2, back));
    CHECK(back == p1 + p2);
    const size_t whole = sse_chunk + sse_overhead;
    const std::string swapped = s2.substr(0, whole) + s1.substr(whole) + s1.substr(0, whole) + s2.substr(whole);
    CHECK_FALSE(sse_open_body(mp, seal.key, swapped, back));
    // And the parts in the other order, with the header naming them so, are not these parts.
    CHECK_FALSE(sse_open_body(mp, seal.key, s2 + s1, back));

    // Version 1 had neither, which is the gap version 2 closes: its cut opens.
    object_meta v1 = sealed_meta(key, seal);
    v1.extra.back().second = "1" + v1.extra.back().second.substr(1);
    const std::string old = sealed_stream(seal.key, body, 0, sse_format_v1);
    v1.size = 2 * sse_chunk;
    CHECK(sse_open_body(v1, seal.key, old, back));
    CHECK(back == body.substr(0, 2 * sse_chunk));
}
TEST_CASE("a sealed put at every edge of its buffers reads back through its chunks and stores no plaintext")
{
    files_only f;
    // A body of unknown length fills whole buffers and can end on one's edge, which leaves its last chunk to write alone.
    struct way { unsigned threads; bool known; uint8_t version; };
    int pooled = 0;
    for (const way& w : {way{0, true, sse_format}, way{2, true, sse_format}, way{0, false, sse_format},
                         way{2, false, sse_format}, way{2, false, sse_format_v1}})
    {
        const auto [threads, known, version] = w;
        tmpdir d;
        rig r(d.path, 4096, 0, threads);
        REQUIRE(r.make_bucket("bkt") == st::ok);
        const sse_key master = sse_random_key();
        for (size_t n : {size_t{0}, size_t{1}, sse_chunk - 1, sse_chunk, sse_chunk + 1, size_t{(1u << 20) - 1},
                         size_t{1u << 20}, size_t{(1u << 20) + 1}, size_t{2u << 20}, size_t{(3u << 20) + 17}})
        {
            INFO("threads " << threads << ", known " << known << ", version " << int(version) << ", size " << n);
            sse_seal_spec seal;
            object_meta m = sealed_meta(master, seal);
            // A part of an upload begun before version 2 is still sealed as version 1.
            seal.version = version;
            m.extra.back().second = std::to_string(version) + m.extra.back().second.substr(1);
            const std::string key = "k" + std::to_string(n);
            const std::string body = pattern(n, static_cast<unsigned>(n) + 11);
            st why = st::ok;
            auto op = r.store->begin_put("bkt", key, m, known ? n : 0, known, why, true, &seal);
            REQUIRE(op);
            size_t off = 0;
            while (off < n && !op->failed())
            {
                const size_t took = op->append(body.data() + off, std::min<size_t>(333333, n - off));
                off += took;
                if (took == 0)
                {
                    bool ready = false;
                    op->on_ready([&] { ready = true; });
                    REQUIRE(r.until([&] { return ready || op->failed(); }));
                }
            }
            put_result p;
            bool fired = false;
            op->finish(nullptr, [&](put_result res) { p = std::move(res); fired = true; });
            REQUIRE(r.until([&] { return fired; }));
            REQUIRE(p.status == st::ok);
            CHECK(p.meta.md5 == md5_of(body));
            const std::string file = slurp(data_path(d.path, "bkt", key));
            const decoded_header h = decode_object_header(file);
            REQUIRE(h.status == header_status::ok);
            CHECK(file.size() == h.header_len + sse_stored_len(n, version));
            if (n >= 64)
                CHECK(file.find(body.substr(n / 2, 32)) == std::string::npos);
            std::string back;
            REQUIRE(sse_open_body(h.meta, seal.key, std::string_view(file).substr(h.header_len), back));
            CHECK(back == body);
            // A body that went through a pooled file names the digest of its sealed bytes, which its roll forward checks.
            const auto sd = std::find_if(h.meta.extra.begin(), h.meta.extra.end(),
                                         [](const auto& e) { return e.first == stored_md5_extra; });
            if (sd != h.meta.extra.end())
            {
                ++pooled;
                CHECK(sd->second == hex(md5_of(std::string_view(file).substr(h.header_len))));
            }
            CHECK((sd == h.meta.extra.end() || (known && n <= (1u << 20))));
        }
    }
    // The pool is filled on first use, so most of the small sealed puts of known length took a file from it.
    CHECK(pooled >= 8);
}

TEST_CASE("an SSE-C put's ETag is not its MD5, and a sealed object comes back from its file after a crash")
{
    tmpdir d;
    const sse_key customer = sse_random_key();
    sse_seal_spec seal;
    const std::string body = pattern(200000, 9);
    md5_t etag{};
    {
        rig r(d.path);
        REQUIRE(r.make_bucket("bkt") == st::ok);
        const object_meta m = sealed_meta(customer, seal, sse_mode::c);
        st why = st::ok;
        auto op = r.store->begin_put("bkt", "c", m, body.size(), true, why, false, &seal);
        REQUIRE(op);
        REQUIRE(op->append(body.data(), body.size()) == body.size());
        put_result p;
        bool fired = false;
        const md5_t right = md5_of(body);
        op->finish(&right, [&](put_result res) { p = std::move(res); fired = true; });
        REQUIRE(r.until([&] { return fired; }));
        REQUIRE(p.status == st::ok);
        CHECK(p.meta.md5 != md5_of(body));
        CHECK(p.meta.md5 == sse_opaque_etag(seal.key, md5_of(body)));
        etag = p.meta.md5;
        r.settle();
    }
    stdfs::remove(journal_path(d.path, "bkt"));
    rig again(d.path);
    CHECK(again.report.corrupt_files == 0);
    const object_meta* m = again.store->find("bkt", "c");
    REQUIRE(m != nullptr);
    CHECK(m->md5 == etag);
    CHECK(sse_mode_of(*m) == sse_mode::c);
    const std::string file = slurp(data_path(d.path, "bkt", "c"));
    std::string back;
    REQUIRE(sse_open_body(*m, seal.key, std::string_view(file).substr(file.size() - sse_stored_len(body.size(), sse_format)), back));
    CHECK(back == body);
}

TEST_CASE("a sealed pooled put whose rename a crash took is rolled forward by the digest of its sealed bytes")
{
    files_only f;
    // SSE-C, so the start that rolls it forward holds no key that could open it.
    const sse_key customer = sse_random_key();
    for (int variant = 0; variant < 4; ++variant)
    {
        INFO("variant " << variant);
        tmpdir d;
        sse_seal_spec seal;
        const std::string v1 = pattern(3000, 1), v2 = pattern(70000, 2);
        std::string file_v1;
        md5_t etag{};
        {
            rig r(d.path);
            r.plain = true;
            REQUIRE(r.make_bucket("bkt") == st::ok);
            REQUIRE(r.put("bkt", "key", v1).status == st::ok);
            REQUIRE(r.until([&] { return !r.store->busy(); }));
            file_v1 = slurp(data_path(d.path, "bkt", "key"));
            const object_meta m = sealed_meta(customer, seal, sse_mode::c);
            // The first pooled put fills the pool, so the one after it is the one that takes a file from it.
            for (int i = 0; i < 2; ++i)
            {
                st why = st::ok;
                auto op = r.store->begin_put("bkt", "key", m, v2.size(), true, why, true, &seal);
                REQUIRE(op);
                REQUIRE(op->append(v2.data(), v2.size()) == v2.size());
                put_result p;
                bool fired = false;
                op->finish(nullptr, [&](put_result res) { p = std::move(res); fired = true; });
                REQUIRE(r.until([&] { return fired; }));
                REQUIRE(p.status == st::ok);
                etag = p.meta.md5;
                REQUIRE(r.until([&] { return !r.store->busy(); }));
            }
            r.store->close(false);
        }
        const std::string pool = d.path + "/bkt/pool/0.00000000000000000000000000000001";
        std::string f = slurp(data_path(d.path, "bkt", "key"));
        const decoded_header h = decode_object_header(f);
        REQUIRE(h.status == header_status::ok);
        const bool named = std::any_of(h.meta.extra.begin(), h.meta.extra.end(),
                                       [](const auto& e) { return e.first == stored_md5_extra; });
        REQUIRE(named);
        if (variant == 1)
            f[f.size() - 100] ^= 1;          // a page of the sealed body that never reached the disk
        else if (variant == 2)
            f.resize(f.size() - 1);          // cut short
        else if (variant == 3)
        {
            // A header that names no digest of its sealed bytes cannot be checked at all.
            object_meta m = h.meta;
            erase_if(m.extra, [](const auto& e) { return e.first == stored_md5_extra; });
            f = encode_object_header(h.key, m, h.header_len) + f.substr(h.header_len);
        }
        stdfs::rename(data_path(d.path, "bkt", "key"), pool);
        spill(pool, f);
        spill(data_path(d.path, "bkt", "key"), file_v1);

        rig again(d.path);
        CHECK(again.report.rolled_forward == (variant == 0 ? 1u : 0u));
        CHECK(count_pool_files(d.path, "bkt") == 0);
        const object_meta* m = again.store->find("bkt", "key");
        REQUIRE(m != nullptr);
        if (variant != 0)
        {
            CHECK(m->md5 == md5_of(v1));
            continue;
        }
        CHECK(m->md5 == etag);
        const std::string file = slurp(data_path(d.path, "bkt", "key"));
        std::string back;
        REQUIRE(sse_open_body(*m, seal.key, std::string_view(file).substr(file.size() - stored_size(*m)), back));
        CHECK(back == v2);
    }
}

TEST_CASE("a retention and a legal hold take a slot of their own, keep the tags beside them, and survive a torn write")
{
    object_meta m;
    m.size     = 5;
    m.mtime_ms = 1700000000000;
    m.md5      = md5_of("bytes");
    set_tags_extra(m, std::string("a\0" "1\0", 4));
    std::string h = encode_object_header("key", m);
    decoded_header d = decode_object_header(h);
    REQUIRE(d.status == header_status::ok);

    // A tag change of a version that never had a lock writes the slot an older binary reads.
    uint64_t at = 0;
    std::string slot = encode_tag_slot(d, std::string("b\0" "2\0", 4), at);
    REQUIRE_FALSE(slot.empty());
    CHECK(slot.substr(0, 8) == std::string_view("SKLTAG\x01\x00", 8));
    h.replace(at, slot.size(), slot);
    d = decode_object_header(h);
    REQUIRE(d.status == header_status::ok);
    CHECK_FALSE(d.lock_slot);

    // A retention: the slot holds the tags, the retention and the hold, and the header reads as the change made it.
    object_meta want = d.meta;
    set_retention_extra(want, retention{lock_mode::governance, 1800000000000});
    slot = encode_tag_slot(d, want, at);
    REQUIRE_FALSE(slot.empty());
    CHECK(slot.substr(0, 8) == std::string_view("SKLTAG\x02\x00", 8));
    h.replace(at, slot.size(), slot);
    d = decode_object_header(h);
    REQUIRE(d.status == header_status::ok);
    CHECK(d.lock_slot);
    CHECK(d.meta == want);

    // A legal hold and new tags after it keep the retention, in the other slot.
    const uint64_t before_at = at;
    want = d.meta;
    set_tags_extra(want, std::string("c\0" "3\0", 4));
    set_retention_extra(want, retention_of(want));
    set_legal_hold_extra(want, "ON");
    slot = encode_tag_slot(d, want, at);
    REQUIRE_FALSE(slot.empty());
    CHECK(at != before_at);
    h.replace(at, slot.size(), slot);
    d = decode_object_header(h);
    REQUIRE(d.status == header_status::ok);
    CHECK(d.meta == want);
    CHECK(retention_of(d.meta) == retention{lock_mode::governance, 1800000000000});
    CHECK(legal_hold_of(d.meta) == "ON");
    CHECK(tags_of(d.meta) == std::string("c\0" "3\0", 4));

    // Torn: the slot before it is the truth again, without the hold and with the tags it had.
    h[at + 30] ^= 0x01;
    d = decode_object_header(h);
    REQUIRE(d.status == header_status::ok);
    CHECK(legal_hold_of(d.meta).empty());
    CHECK(retention_of(d.meta).mode == lock_mode::governance);
    CHECK(tags_of(d.meta) == std::string("b\0" "2\0", 4));

    // A retention removed in a slot stays removed over the one the header was written with.
    object_meta locked = m;
    set_retention_extra(locked, retention{lock_mode::compliance, 1900000000000});
    std::string h2 = encode_object_header("key", locked);
    decoded_header d2 = decode_object_header(h2);
    object_meta none = d2.meta;
    set_retention_extra(none, retention{});
    slot = encode_tag_slot(d2, none, at);
    REQUIRE_FALSE(slot.empty());
    h2.replace(at, slot.size(), slot);
    d2 = decode_object_header(h2);
    REQUIRE(d2.status == header_status::ok);
    CHECK(retention_of(d2.meta).mode == lock_mode::none);
    // And a tag change after it does not bring the header's retention back.
    slot = encode_tag_slot(d2, std::string("z\0" "9\0", 4), at);
    REQUIRE_FALSE(slot.empty());
    h2.replace(at, slot.size(), slot);
    d2 = decode_object_header(h2);
    CHECK(retention_of(d2.meta).mode == lock_mode::none);
    CHECK(tags_of(d2.meta) == std::string("z\0" "9\0", 4));
}

TEST_CASE("what a lock lets go: a legal hold nothing, COMPLIANCE nothing until it runs out, GOVERNANCE the bypass")
{
    const int64_t now = 1800000000000;
    object_meta m;
    CHECK_FALSE(lock_holds(m, now, false));
    set_retention_extra(m, retention{lock_mode::governance, now + 1});
    CHECK(lock_holds(m, now, false));
    CHECK_FALSE(lock_holds(m, now, true));
    CHECK_FALSE(lock_holds(m, now + 1, false));
    set_retention_extra(m, retention{lock_mode::compliance, now + 1});
    CHECK(lock_holds(m, now, true));
    CHECK_FALSE(lock_holds(m, now + 1, true));
    set_legal_hold_extra(m, "ON");
    CHECK(lock_holds(m, now + 5, true));
    set_legal_hold_extra(m, "OFF");
    CHECK_FALSE(lock_holds(m, now + 5, true));

    const retention gov{lock_mode::governance, now + 100};
    const retention comp{lock_mode::compliance, now + 100};
    CHECK(retention_change_allowed(gov, retention{lock_mode::governance, now + 200}, now, false));
    CHECK_FALSE(retention_change_allowed(gov, retention{lock_mode::governance, now + 50}, now, false));
    CHECK(retention_change_allowed(gov, retention{lock_mode::governance, now + 50}, now, true));
    CHECK_FALSE(retention_change_allowed(gov, comp, now, false));
    CHECK(retention_change_allowed(gov, comp, now, true));
    CHECK_FALSE(retention_change_allowed(gov, retention{}, now, false));
    CHECK(retention_change_allowed(comp, retention{lock_mode::compliance, now + 100}, now, false));
    CHECK(retention_change_allowed(comp, retention{lock_mode::compliance, now + 101}, now, false));
    CHECK_FALSE(retention_change_allowed(comp, retention{lock_mode::compliance, now + 99}, now, true));
    CHECK_FALSE(retention_change_allowed(comp, gov, now, true));
    CHECK_FALSE(retention_change_allowed(comp, retention{}, now, true));
    // Run out, it is no retention at all.
    CHECK(retention_change_allowed(comp, retention{}, now + 100, false));
}

TEST_CASE("the store refuses to remove a locked version, lets the bypass lift GOVERNANCE, and reads the lock from the file")
{
    tmpdir d;
    auto change = [](rig& r, const std::string& key, const std::string& id, header_change c)
    {
        st got = st::io_error;
        bool fired = false;
        r.store->change_header("bkt", key, id, std::move(c), [&](st s, std::string) { got = s; fired = true; });
        REQUIRE(r.until([&] { return fired; }));
        return got;
    };
    auto purge = [](rig& r, const std::string& key, const std::string& id, bool bypass)
    {
        st got = st::io_error;
        bool fired = false;
        r.store->remove_version("bkt", key, id, [&](remove_result rr) { got = rr.status; fired = true; }, bypass);
        REQUIRE(r.until([&] { return fired; }));
        return got;
    };
    using kind = header_change::kind;
    const int64_t later = 4102444800000;
    std::string g, c;
    {
        rig r(d.path);
        REQUIRE(r.make_bucket("bkt") == st::ok);
        r.set_doc(bucket_doc::versioning, "bkt",
                  "<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>");
        g = version_of(r.put("bkt", "g", "governed").meta).id;
        c = version_of(r.put("bkt", "c", "complied").meta).id;
        CHECK(change(r, "g", g, {kind::retention, retention_value({lock_mode::governance, later}), false}) == st::ok);
        CHECK(change(r, "c", c, {kind::retention, retention_value({lock_mode::compliance, later}), false}) == st::ok);
        CHECK(change(r, "c", c, {kind::retention, retention_value({lock_mode::compliance, later - 1}), true}) ==
              st::locked);
        CHECK(change(r, "g", g, {kind::legal_hold, "ON", false}) == st::ok);
        CHECK(purge(r, "g", g, true) == st::locked);
        CHECK(change(r, "g", g, {kind::legal_hold, "OFF", false}) == st::ok);
        CHECK(purge(r, "g", g, false) == st::locked);
        CHECK(purge(r, "c", c, true) == st::locked);
        // A delete marker in front of a locked version is no removal of it.
        CHECK(r.del("bkt", "c") == st::ok);
        CHECK(r.store->find_version("bkt", "c", c) != nullptr);
        r.settle();
    }
    // The journals gone, the files alone say what is locked.
    for (const auto& e : stdfs::directory_iterator(d.path + "/bkt"))
        if (e.path().filename().string().starts_with("index."))
            stdfs::remove(e.path());
    rig again(d.path);
    const object_meta* gm = again.store->find_version("bkt", "g", g);
    const object_meta* cm = again.store->find_version("bkt", "c", c);
    REQUIRE(gm != nullptr);
    REQUIRE(cm != nullptr);
    CHECK(retention_of(*gm) == retention{lock_mode::governance, later});
    CHECK(legal_hold_of(*gm) == "OFF");
    CHECK(retention_of(*cm) == retention{lock_mode::compliance, later});
    CHECK(purge(again, "c", c, true) == st::locked);
    CHECK(purge(again, "g", g, true) == st::ok);
    CHECK(again.store->find_version("bkt", "g", g) == nullptr);
}

TEST_CASE("a pool with no threads runs the work and its completion at submit, and a stopped pool runs neither")
{
    hash_pool none(0);
    int order = 0, work_at = 0, done_at = 0;
    none.submit(0, [&] { work_at = ++order; }, [&] { done_at = ++order; });
    CHECK(work_at == 1);
    CHECK(done_at == 2);

    none.stop();
    bool ran = false;
    none.submit(0, [&] { ran = true; }, [&] { ran = true; });
    CHECK_FALSE(ran);
}

TEST_CASE("x-amz-meta-mtime: rclone's seconds.nanoseconds both ways, the older forms read")
{
    CHECK(mtime_meta_value(1614830767123456700) == "1614830767.123456700");
    CHECK(mtime_meta_value(5) == "0.000000005");
    // Before 1970: a minus and the distance, both ways.
    CHECK(mtime_meta_value(-1) == "-0.000000001");
    CHECK(mtime_meta_value(-1500000000) == "-1.500000000");
    int64_t ns = 0;
    CHECK(parse_mtime_meta("1614830767.123456700", ns));
    CHECK(ns == 1614830767123456700);
    // A fraction shorter or longer than nine digits, as rclone and others write it.
    CHECK(parse_mtime_meta("1614830767.5", ns));
    CHECK(ns == 1614830767500000000);
    CHECK(parse_mtime_meta("1614830767.1234567891", ns));
    CHECK(ns == 1614830767123456789);
    // Whole seconds (rsync's -t over the drive), and a whole count of ns (sync's form before rclone's).
    CHECK(parse_mtime_meta("1614830767", ns));
    CHECK(ns == 1614830767000000000);
    CHECK(parse_mtime_meta("1614830767123456789", ns));
    CHECK(ns == 1614830767123456789);
    // The edges of 64 bits of ns: the last time they hold reads, one ns past it is refused, not wrapped.
    CHECK(parse_mtime_meta("9223372036.854775807", ns));
    CHECK(ns == INT64_MAX);
    CHECK_FALSE(parse_mtime_meta("9223372036.854775808", ns));
    CHECK_FALSE(parse_mtime_meta("9223372036.999999999", ns));
    CHECK(parse_mtime_meta("-1.500000000", ns));
    CHECK(ns == -1500000000);
    CHECK(parse_mtime_meta("-5", ns));
    CHECK(ns == -5000000000);
    for (const char* bad : {"", ".5", "x", "12x", "1.x", "-", "--5", "-.5", "99999999999999999999"})
        CHECK_MESSAGE(!parse_mtime_meta(bad, ns), bad);
    object_meta m;
    m.mtime_ms = 1700000000123;
    CHECK(shown_mtime_ns(m) == 1700000000123000000);
    m.extra.emplace_back(std::string(mtime_extra), "1600000000.000000100");
    CHECK(shown_mtime_ns(m) == 1600000000000000100);

    // Past what ns hold (SMB's FILETIMEs, smbtorture's time_t_15032385535): written and read as FILETIMEs.
    const int64_t far = filetime_1970 + 150323855350000000;
    CHECK(mtime_meta_value_of_filetime(far) == "15032385535.000000000");
    CHECK(mtime_meta_value_of_filetime(filetime_1970) == "0.000000000");
    CHECK(mtime_meta_value_of_filetime(filetime_1970 - 1) == "-0.000000100");
    CHECK(mtime_meta_value_of_filetime(0) == "-11644473600.000000000");
    m.extra.back().second = mtime_meta_value_of_filetime(far);
    CHECK(shown_mtime_ft(m) == far);
    CHECK(shown_mtime_ns(m) == INT64_MAX / 100 * 100);
    int64_t ft = 0;
    CHECK(socketley::fs::parse_mtime_text_ft("-11644473600.000000000", ft));
    CHECK(ft == 0);
    CHECK(socketley::fs::parse_mtime_text_ft("1614830767.1234567", ft));
    CHECK(ft == filetime_1970 + 16148307671234567);
    CHECK(socketley::fs::parse_mtime_text_ft("-0.000000100", ft));
    CHECK(ft == filetime_1970 - 1);
    CHECK_FALSE(socketley::fs::parse_mtime_text_ft("922337203685.4775807", ft));
    CHECK_FALSE(socketley::fs::parse_mtime_text_ft("99999999999999999999", ft));
    // A modify time keeps its ns (rsync and NFS compare them): the ns past the 100 beside the FILETIME, both sides of
    // 1970 and past 2262.
    uint8_t sub = 0;
    CHECK(mtime_meta_value_of_filetime(filetime_1970 + 16148307671234567, 89) == "1614830767.123456789");
    CHECK(socketley::fs::parse_mtime_text_ft("1614830767.123456789", ft, &sub));
    CHECK((ft == filetime_1970 + 16148307671234567 && sub == 89));
    CHECK(mtime_meta_value_of_filetime(filetime_1970 - 1, 50) == "-0.000000050");
    CHECK(socketley::fs::parse_mtime_text_ft("-0.000000050", ft, &sub));
    CHECK((ft == filetime_1970 - 1 && sub == 50));
    CHECK(mtime_meta_value_of_filetime(filetime_1970 - 10000000, 50) == "-0.999999950");
    CHECK(mtime_meta_value_of_filetime(far, 7) == "15032385535.000000007");
    CHECK(socketley::fs::parse_mtime_text_ft("-15032385535.000000007", ft, &sub));
    CHECK((ft == filetime_1970 - 150323855350000001 && sub == 93));
    m.extra.back().second = "1614830767.123456789";
    CHECK(shown_mtime_ns(m) == 1614830767123456789);
}

TEST_CASE("a read of a log record that a compaction replaces before it completes is read again from the new log")
{
    tmpdir d;
    rig r(d.path);
    r.plain = true;
    REQUIRE(r.make_bucket("bkt") == st::ok);
    const std::string body(3000, 'k');
    REQUIRE(r.put("bkt", "k", body).status == st::ok);
    REQUIRE(r.put("bkt", "x", std::string(3000, '1')).status == st::ok);
    REQUIRE(r.put("bkt", "x", std::string(3000, '2')).status == st::ok);
    test_access<object_store>::roll(*r.store, "bkt");
    // A record in the new segment makes the sealed one wholly durable, which a compaction plan waits for.
    REQUIRE(r.put("bkt", "y", std::string(100, 'y')).status == st::ok);
    REQUIRE(r.until([&] { return test_access<object_store>::durable(*r.store, "bkt"); }));

    // The read is queued on the segment's descriptor; the compaction closes it and another file takes its number.
    open_result o;
    bool fired = false;
    r.store->open_object("bkt", "k", 16, [&](open_result got) { o = std::move(got); fired = true; });
    test_access<object_store>::compact_now(*r.store, "bkt");
    const std::string junk = d.path + "/junk";
    {
        std::ofstream(junk) << std::string(16384, 'z');
    }
    const int other = ::open(junk.c_str(), O_RDONLY | O_CLOEXEC);
    REQUIRE(other >= 0);
    REQUIRE(r.until([&] { return fired; }));
    REQUIRE(o.status == st::ok);
    REQUIRE(o.fd >= 0);
    std::string got(body.size(), '\0');
    CHECK(::pread(o.fd, got.data(), got.size(), static_cast<off_t>(o.data_off)) == static_cast<ssize_t>(got.size()));
    CHECK(got == body);
    ::close(o.fd);
    ::close(other);
}
