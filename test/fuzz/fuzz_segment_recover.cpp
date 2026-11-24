// Fuzz target: a stream partition's start after a crash (socketley/shared/persist/segment_log.h log::open) -- the
// segments, index files and checkpoints a stop left on the disk, read back batch by batch with their CRCs and cut at
// the first that is torn (§8.4: "jedes Mal muss der Start genau bis zum letzten heilen Batch kommen").
//
// The input is a log directory: a flag byte, then either
//   * built: one to three segments of well-formed v2 batches made here (offsets with gaps, some past a segment's
//     32-bit range, control and transactional batches), then a few corruptions (a cut, a byte flipped, bytes
//     overwritten, garbage or zeros appended, a length made to run past the end); or
//   * raw: one to three segments of the input's bytes as they are, with bases from the input.
// The flag byte adds a clean mark, a recovery point, the sealed segments' index files, a leader-epoch checkpoint and a
// log start offset, each from the input.
//
// Properties checked, beyond "did it crash":
//   * with no clean mark and no recovery point (every segment read with its CRCs), the start is exactly the one an
//     independent walk here gives: each segment cut where its first bad batch begins (no batch, a length running past
//     the end, a format before v2, counts that disagree, offsets going back, past the segment's 32-bit range or into
//     the next segment's, a CRC-32C that does not match -- computed here, not with the log's crc), zeros there not
//     counted as torn, a sealed segment that tears the last and those after it gone; the end, the start, the torn
//     bytes and the segments kept are those of that walk;
//   * then every read is the walk's: an offset below the start or past the end out of range, the end empty, any other
//     the batch holding it (or the first after it) at its position, whole, and the next offset given never past a
//     batch the reader has not had;
//   * any configuration without a clean mark: the start is idempotent -- the log opened again finds nothing torn and
//     the same start, end and segments;
//   * any configuration: every span read lies within its file.
//
// WHAT THIS TARGET DOES NOT COVER: the batches' records (fuzz_kafka_request, fuzz_decompress), appending after the
// start (it needs the ring: test_segment_log), the producer snapshots, compaction's .cleaned swap.

#include "fuzz_common.h"
#include "shared/loop/event_loop.h"
#include "shared/persist/segment_log.h"

#include <dirent.h>
#include <signal.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <cinttypes>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace sl = socketley::seglog;

namespace
{

// ─── CRC-32C, independently of socketley::crc ───────────────────────────────
uint32_t crc32c(const char* p, size_t n)
{
    static uint32_t table[256];
    static bool made = false;
    if (!made)
    {
        for (uint32_t i = 0; i < 256; ++i)
        {
            uint32_t c = i;
            for (int k = 0; k < 8; ++k)
                c = (c & 1) ? (c >> 1) ^ 0x82F63B78u : c >> 1;
            table[i] = c;
        }
        made = true;
    }
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < n; ++i)
        c = table[(c ^ static_cast<uint8_t>(p[i])) & 0xff] ^ (c >> 8);
    return c ^ 0xFFFFFFFFu;
}

uint64_t be(const char* p, int n)
{
    uint64_t v = 0;
    for (int i = 0; i < n; ++i)
        v = (v << 8) | static_cast<uint8_t>(p[i]);
    return v;
}
void put(std::string& s, uint64_t v, int n)
{
    for (int i = n - 1; i >= 0; --i)
        s += static_cast<char>((v >> (8 * i)) & 0xff);
}

struct input
{
    const uint8_t* p;
    size_t n;
    size_t at{0};
    bool empty() const { return at >= n; }
    uint8_t u8() { return at < n ? p[at++] : 0; }
    uint32_t u32() { uint32_t v = 0; for (int i = 0; i < 4; ++i) v = (v << 8) | u8(); return v; }
    uint64_t u64() { return (static_cast<uint64_t>(u32()) << 32) | u32(); }
    std::string bytes(size_t k)
    {
        k = std::min(k, n - std::min(at, n));
        std::string s(reinterpret_cast<const char*>(p + at), k);
        at += k;
        return s;
    }
};

// A v2 batch: `rc` records over offsets base..base+lod, `extra` bytes standing for them.
std::string make_batch(int64_t base, int32_t lod, int32_t rc, int16_t attrs, int64_t ts, const std::string& extra)
{
    std::string b;
    put(b, static_cast<uint64_t>(base), 8);
    put(b, 49 + extra.size(), 4);
    put(b, 7, 4);    // leader epoch
    b += '\x02';
    put(b, 0, 4);    // the CRC, below
    put(b, static_cast<uint16_t>(attrs), 2);
    put(b, static_cast<uint32_t>(lod), 4);
    put(b, static_cast<uint64_t>(ts), 8);
    put(b, static_cast<uint64_t>(ts + lod), 8);
    put(b, static_cast<uint64_t>(-1), 8);
    put(b, static_cast<uint16_t>(-1), 2);
    put(b, static_cast<uint32_t>(-1), 4);
    put(b, static_cast<uint32_t>(rc), 4);
    b += extra;
    const uint32_t c = crc32c(b.data() + 21, b.size() - 21);
    for (int i = 0; i < 4; ++i)
        b[17 + i] = static_cast<char>((c >> (8 * (3 - i))) & 0xff);
    return b;
}

struct seg
{
    int64_t base;
    std::string bytes;
};

// ─── the independent walk ───────────────────────────────────────────────────
struct batch_at
{
    int64_t base, last;
    size_t seg;
    uint64_t pos, size;
};
struct walked
{
    uint64_t size;   // what is kept
    int64_t end;
    bool torn;       // cut where bytes other than a room's zeros were
};

// `below`: the next segment's base, which a sealed segment's batches stay below.
walked walk(const seg& s, size_t si, int64_t below, std::vector<batch_at>& out)
{
    const std::string& d = s.bytes;
    uint64_t pos = 0;
    int64_t next = s.base;
    bool bad = false;
    while (pos < d.size())
    {
        if (d.size() - pos < 12) { bad = true; break; }
        const int32_t len = static_cast<int32_t>(be(d.data() + pos + 8, 4));
        const uint64_t whole = 12 + static_cast<uint64_t>(len < 0 ? 0 : len);
        if (len < 49 || pos + whole > d.size() || whole > (256u << 20)) { bad = true; break; }
        const char* p = d.data() + pos;
        const auto base = static_cast<int64_t>(be(p, 8));
        const auto attrs = static_cast<int16_t>(be(p + 21, 2));
        const auto lod = static_cast<int32_t>(be(p + 23, 4));
        const auto rc = static_cast<int32_t>(be(p + 57, 4));
        // Offsets past INT32_MAX from the segment's base are beyond what its index holds and its writer rolls before.
        if (p[16] != 2 || lod < 0 || rc < 0 || (!(attrs & 32) && rc > 0 && lod < rc - 1) || base < next ||
            static_cast<uint64_t>(base) - static_cast<uint64_t>(s.base) + static_cast<uint64_t>(lod) > 0x7fffffffu ||
            base >= below || static_cast<uint64_t>(below) - static_cast<uint64_t>(base) <= static_cast<uint64_t>(lod) ||
            crc32c(p + 21, whole - 21) != static_cast<uint32_t>(be(p + 17, 4)))
        {
            bad = true;
            break;
        }
        const auto last = static_cast<int64_t>(static_cast<uint64_t>(base) + static_cast<uint64_t>(lod));
        out.push_back({base, last, si, pos, whole});
        pos += whole;
        next = static_cast<int64_t>(static_cast<uint64_t>(last) + 1);
    }
    bool zeros = false;
    if (bad && pos + 12 <= d.size())
    {
        zeros = true;
        for (int i = 0; i < 12; ++i)
            zeros = zeros && d[pos + i] == 0;
    }
    return {bad ? pos : d.size(), next, bad && !zeros};
}

// ─── the directory ──────────────────────────────────────────────────────────
std::string g_dir;

void wipe(const std::string& dir)
{
    if (DIR* d = ::opendir(dir.c_str()))
    {
        while (const dirent* e = ::readdir(d))
            if (std::strcmp(e->d_name, ".") && std::strcmp(e->d_name, ".."))
                ::unlink((dir + "/" + e->d_name).c_str());
        ::closedir(d);
    }
}

void remove_dir()
{
    if (g_dir.empty())
        return;
    wipe(g_dir + "/p");
    ::rmdir((g_dir + "/p").c_str());
    ::rmdir(g_dir.c_str());
}

// `<tmp>/fuzz_segment_recover.<pid>`, removed at exit; one a run that crashed left (its process gone) removed by the
// next run's start.
const std::string& part_dir()
{
    static std::string p;
    if (p.empty())
    {
        const char* env = std::getenv("TMPDIR");
        const std::string tmp = ::access("/dev/shm", W_OK) == 0 ? "/dev/shm" : (env ? env : "/tmp");
        if (DIR* d = ::opendir(tmp.c_str()))
        {
            constexpr std::string_view stem = "fuzz_segment_recover.";
            while (const dirent* e = ::readdir(d))
            {
                const std::string_view n = e->d_name;
                if (!n.starts_with(stem) || n.size() == stem.size())
                    continue;
                char* end = nullptr;
                const long pid = std::strtol(e->d_name + stem.size(), &end, 10);
                if (*end == 0 && pid > 0 && ::kill(static_cast<pid_t>(pid), 0) != 0 && errno == ESRCH)
                {
                    const std::string old = tmp + "/" + std::string(n);
                    wipe(old + "/p");
                    ::rmdir((old + "/p").c_str());
                    ::rmdir(old.c_str());
                }
            }
            ::closedir(d);
        }
        g_dir = tmp + "/fuzz_segment_recover." + std::to_string(::getpid());
        if (::mkdir(g_dir.c_str(), 0700) != 0 && errno != EEXIST)
            std::abort();
        std::atexit(remove_dir);
        p = g_dir + "/p";
    }
    return p;
}

void write_file(const std::string& path, const std::string& s)
{
    const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0)
        return;
    if (!s.empty() && ::write(fd, s.data(), s.size()) != static_cast<ssize_t>(s.size())) {}
    ::close(fd);
}

std::string name_of(int64_t base, const char* ext)
{
    char n[48];
    std::snprintf(n, sizeof n, "/%020" PRId64 "%s", base, ext);
    return n;
}

uint64_t file_size(int fd)
{
    struct stat st{};
    return ::fstat(fd, &st) == 0 ? static_cast<uint64_t>(st.st_size) : 0;
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 2)
        return 0;
    input in{data, size};
    const uint8_t flags = in.u8();
    const bool raw = flags & 1, clean = flags & 2, with_point = flags & 4, with_index = flags & 8,
               with_epochs = flags & 16, with_start = flags & 32;

    // The segments.
    std::vector<seg> segs;
    const size_t nseg = 1 + in.u8() % 3;
    int64_t next = raw ? 0 : static_cast<int64_t>(in.u8()) * 1000;
    for (size_t i = 0; i < nseg; ++i)
    {
        seg s;
        if (raw)
        {
            s.base = static_cast<int64_t>(in.u32() % 100000);
            s.bytes = in.bytes(in.u32() % 4096);
        }
        else
        {
            s.base = next;
            const size_t nb = 1 + in.u8() % 6;
            for (size_t k = 0; k < nb; ++k)
            {
                const uint8_t shape = in.u8();
                const int32_t rc = 1 + (shape & 3);
                const int32_t lod = rc - 1 + ((shape & 4) ? (in.u8() & 15) : 0);
                // A gap before it: none, a few offsets (compacted away), or past the segment's 32-bit range.
                int64_t gap = 0;
                if (shape & 8)
                    gap = in.u8();
                if ((shape & 0x30) == 0x30)
                    gap += static_cast<int64_t>(in.u8()) << 28;
                const int16_t attrs = static_cast<int16_t>((shape & 0x40) ? 16 : 0) | static_cast<int16_t>((shape & 0x80) ? 32 : 0);
                const int64_t base = next + gap;
                s.bytes += make_batch(base, lod, rc, attrs, 1700000000000 + base, in.bytes(in.u8() % 48));
                next = base + lod + 1;
            }
        }
        segs.push_back(std::move(s));
    }
    // Bases unique and in order, as the names on a disk are.
    std::sort(segs.begin(), segs.end(), [](const seg& a, const seg& b) { return a.base < b.base; });
    segs.erase(std::unique(segs.begin(), segs.end(), [](const seg& a, const seg& b) { return a.base == b.base; }), segs.end());

    // What a crash or a bad disk did to them.
    const size_t nops = raw ? 0 : in.u8() % 4;
    for (size_t k = 0; k < nops && !segs.empty(); ++k)
    {
        seg& s = segs[in.u8() % segs.size()];
        const uint8_t op = in.u8() % 6;
        const uint64_t at = s.bytes.empty() ? 0 : in.u32() % s.bytes.size();
        switch (op)
        {
        case 0: s.bytes.resize(at); break;
        case 1: if (!s.bytes.empty()) s.bytes[at] = static_cast<char>(s.bytes[at] ^ (1 | in.u8())); break;
        case 2: { const std::string w = in.bytes(1 + in.u8() % 16); s.bytes.replace(at, std::min(w.size(), s.bytes.size() - at), w); break; }
        case 3: s.bytes += in.bytes(in.u8() % 64); break;
        case 4: s.bytes.resize(at); s.bytes.append(12 + in.u8() * 16u, '\0'); break;
        case 5: if (at + 12 <= s.bytes.size()) for (int i = 0; i < 4; ++i) s.bytes[at + 8 + i] = static_cast<char>(i ? 0xff : 0x10); break;
        }
    }

    // The directory as the stop left it.
    const std::string& dir = part_dir();
    wipe(dir);
    ::mkdir(dir.c_str(), 0700);
    for (const seg& s : segs)
        write_file(dir + name_of(s.base, ".log"), s.bytes);
    if (clean)
        write_file(dir + "/.clean", "");
    int64_t point = 0;
    if (with_point)
    {
        point = static_cast<int64_t>(in.u32() % 200000);
        write_file(dir + "/recovery-point-offset-checkpoint", "0\n1\n" + std::to_string(point) + "\n");
    }
    if (with_index && segs.size() > 1)
        for (size_t i = 0; i + 1 < segs.size(); ++i)
        {
            write_file(dir + name_of(segs[i].base, ".index"), in.bytes(8 * (in.u8() % 6)));
            write_file(dir + name_of(segs[i].base, ".timeindex"), in.bytes(12 * (in.u8() % 6)));
        }
    if (with_epochs)
        write_file(dir + "/leader-epoch-checkpoint", in.bytes(in.u8()));
    std::string start_text;
    if (with_start)
    {
        start_text = std::to_string(static_cast<int64_t>(in.u64() % 400000) - 1000);
        write_file(dir + "/log-start-offset", start_text);
    }

    // The independent walk, for a start that reads every segment with its CRCs.
    const bool exact = !clean && !with_point;
    std::vector<batch_at> batches;
    uint64_t torn_bytes = 0;
    int64_t end = 0;
    size_t kept = 0;
    for (size_t i = 0; i < segs.size(); ++i)
    {
        const walked w = walk(segs[i], i, i + 1 < segs.size() ? segs[i + 1].base : INT64_MAX, batches);
        if (w.torn)
            torn_bytes += segs[i].bytes.size() - w.size;
        end = w.end;
        kept = i + 1;
        if (w.size != segs[i].bytes.size())
            break;
    }
    int64_t start = with_start ? std::strtoll(start_text.c_str(), nullptr, 10) : 0;
    if (segs.empty())
        end = start;
    else if (start < segs.front().base)
        start = segs.front().base;
    if (start > end)
        start = end;

    static event_loop loop{64};
    static sl::ring_owner ring(loop);
    sl::options o;
    o.index_interval = 1 + in.u8() % 200;   // many index entries, so reads go through the index files
    sl::log::recovered rec;
    std::string why;
    std::unique_ptr<sl::log> l = sl::log::open(ring, dir, o, rec, why);
    if (!l)
        return 0;

    if (exact && !segs.empty())
    {
        FUZZ_CHECK(l->end() == end, "segment_recover: the end is the last whole batch's");
        FUZZ_CHECK(l->start() == start, "segment_recover: the start");
        FUZZ_CHECK(rec.torn_bytes == torn_bytes, "segment_recover: the torn bytes");
        FUZZ_CHECK(l->segment_count() == kept, "segment_recover: the segments kept");
        const auto infos = l->segments();
        for (size_t i = 0; i < infos.size() && i < kept; ++i)
        {
            uint64_t want = 0;
            for (const batch_at& b : batches)
                if (b.seg == i)
                    want = b.pos + b.size;
            FUZZ_CHECK(infos[i].base == segs[i].base && infos[i].size == want, "segment_recover: a segment cut where it tears");
        }
    }

    // Reads: each offset the batches begin and end at, those just outside, and the start and the end.
    std::vector<int64_t> offs{l->start(), l->end(), l->start() - 1, l->end() + 1, l->end() - 1};
    for (const batch_at& b : batches)
    {
        offs.push_back(b.base);
        offs.push_back(b.last);
        offs.push_back(b.base - 1);
        offs.push_back(b.base + (b.last - b.base) / 2);
    }
    const uint32_t max_bytes = 1 + in.u8() * 64u;
    for (const int64_t off : offs)
    {
        sl::span sp;
        const sl::read_status st = l->read(off, max_bytes, sp);
        if (st == sl::read_status::ok && sp.len > 0)
            FUZZ_CHECK(sp.fd >= 0 && sp.pos + sp.len <= file_size(sp.fd), "segment_recover: a span within its file");
        if (!exact)
            continue;
        if (off < l->start() || off > l->end())
        {
            FUZZ_CHECK(st == sl::read_status::out_of_range, "segment_recover: out of range");
            continue;
        }
        FUZZ_CHECK(st == sl::read_status::ok, "segment_recover: a read in range");
        const batch_at* want = nullptr;
        for (const batch_at& b : batches)
            if (b.last >= off && b.seg < kept)
            {
                want = &b;
                break;
            }
        if (off == l->end() || !want)
        {
            FUZZ_CHECK(sp.len == 0, "segment_recover: nothing at the end");
            continue;
        }
        FUZZ_CHECK(sp.pos == want->pos && sp.len >= want->size, "segment_recover: the batch holding the offset, whole");
        char h[12];
        FUZZ_CHECK(::pread(sp.fd, h, sizeof h, static_cast<off_t>(sp.pos)) == 12 &&
                       static_cast<int64_t>(be(h, 8)) == want->base,
                   "segment_recover: the batch's bytes");
        if (sp.next >= 0)
        {
            // The last batch the span holds whole; no batch begins between it and the next offset given.
            int64_t had = want->last;
            for (const batch_at& b : batches)
                if (b.seg == want->seg && b.pos >= sp.pos && b.pos + b.size <= sp.pos + sp.len)
                    had = b.last;
            FUZZ_CHECK(sp.next > had, "segment_recover: the next offset is past what was read");
            for (const batch_at& b : batches)
                FUZZ_CHECK(!(b.seg < kept && b.base > had && b.base < sp.next && b.last >= sp.next),
                           "segment_recover: the next offset skips no batch");
            bool skipped = false;
            for (const batch_at& b : batches)
                skipped = skipped || (b.seg < kept && b.last > had && b.last < sp.next);
            FUZZ_CHECK(!skipped, "segment_recover: the next offset skips no batch");
        }
    }
    // offset_for_time: within the log, where its segments were read with their CRCs (below a recovery point they are
    // taken as they are, and a bad disk's bytes there are what they are).
    const int64_t t = l->offset_for_time(1700000000000 + static_cast<int64_t>(in.u32() % 100000));
    FUZZ_CHECK(!exact || (t >= l->start() && t <= l->end()), "segment_recover: offset_for_time within the log");

    // Opened again with nothing between: nothing more is torn.
    if (!clean)
    {
        const int64_t s1 = l->start(), e1 = l->end();
        const size_t n1 = l->segment_count();
        l.reset();
        sl::log::recovered rec2;
        l = sl::log::open(ring, dir, o, rec2, why);
        FUZZ_CHECK(l != nullptr, "segment_recover: opened again");
        FUZZ_CHECK(rec2.torn_bytes == 0 && l->start() == s1 && l->end() == e1 && l->segment_count() == n1,
                   "segment_recover: a second start finds the first's log");
    }
    return 0;
}
