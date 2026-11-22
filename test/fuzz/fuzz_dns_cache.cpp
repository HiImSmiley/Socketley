// Fuzz target: the resolver cache's readers of bytes it did not write itself (socketley/shared/dns/cache.cpp).
//
// The region every shard maps is written by every shard, and one that died mid-write leaves what it left; a snapshot
// (cache.snap) is read back from disk at start, where anything with the runtime's account may have put it. Writing
// over a live region full of entries is fuzz_dns_resolver's mode 3; this target reads the other two:
//
//   mode 0  the rest is a snapshot's body (its magic, version and checksum put around it, so the bytes reach the reader):
//           restore() into a fresh region refuses it or keeps entries, and what it keeps is snapshotted again and that
//           snapshot restores, into another fresh region, no more than were kept
//   mode 1  the rest is laid over a region's first bytes, its header among them: attach() refuses it or attaches,
//           and an attached region answers lookups, an insert, a snapshot and a flush within its bounds
//
// What must hold beside no report from the sanitizers: a lookup's answer fits the buffer it was given and begins with
// the question it was asked; a restore keeps no more entries than its input could hold.

#include <sys/mman.h>

#include <cstring>
#include <string>
#include <string_view>
#include <vector>

#include "fuzz_common.h"
#include "shared/dns/cache.h"
#include "shared/util/crc.h"

namespace
{

namespace dn = socketley::dns;

constexpr size_t maxmemory = 1u << 20;

struct region
{
    void* base{nullptr};
    size_t len{0};
    region()
    {
        len = dn::cache::region_size(maxmemory);
        base = ::mmap(nullptr, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (base == MAP_FAILED)
            base = nullptr;
    }
    ~region()
    {
        if (base)
            ::munmap(base, len);
    }
    region(const region&) = delete;
    region& operator=(const region&) = delete;
};

// A question for `name` (wire) of `type` at out[0..12+name+4), as a client's would be.
size_t question(uint8_t* out, std::string_view name, uint16_t type)
{
    std::memset(out, 0, 12);
    out[5] = 1;
    std::memcpy(out + 12, name.data(), name.size());
    size_t at = 12 + name.size();
    out[at++] = static_cast<uint8_t>(type >> 8);
    out[at++] = static_cast<uint8_t>(type);
    out[at++] = 0;
    out[at++] = 1;
    return at;
}

// A few lookups the region must answer within its bounds: each a miss, or an answer that fits and keeps the question.
void ask_some(dn::cache& c, uint32_t now)
{
    static const std::string_view names[] = {std::string_view("\x07""example\x03""com\x00", 13),
                                             std::string_view("\x01""a\x00", 3), std::string_view("\x00", 1)};
    static const uint16_t types[] = {1, 28, 2, 15};
    std::vector<uint8_t> out(4096);
    for (const auto n : names)
        for (const auto t : types)
            for (const auto what : {dn::cache::kind::answer, dn::cache::kind::delegation})
            {
                const size_t qend = question(out.data(), n, t);
                const std::vector<uint8_t> asked(out.begin(), out.begin() + static_cast<long>(qend));
                dn::cache::hit_info info;
                dn::cache::key k{n, t, 1, 0, 0, what};
                const size_t len = c.lookup(k, out.data(), qend, out.size(), now, info);
                if (len == 0)
                    continue;
                FUZZ_CHECK(len >= qend && len <= out.size(), "a cached answer that does not fit its buffer");
                FUZZ_CHECK(std::memcmp(out.data() + 12, asked.data() + 12, qend - 12) == 0,
                           "a cached answer that changed the question it was asked");
            }
}

void restored(const uint8_t* d, size_t n)
{
    region r1;
    if (!r1.base || !dn::cache::format(r1.base, r1.len))
        return;
    dn::cache c1;
    if (!c1.attach(r1.base, r1.len, 0))
        return;
    const uint32_t now = 1000;
    // The snapshot's own frame -- its magic and version, from one of an empty cache -- around the bytes, and the
    // checksum it ends in computed over them, so the bytes reach the reader rather than its checksum.
    const std::string empty = c1.snapshot(now, 1'800'000'000);
    if (empty.size() < 20)
        return;
    std::string snap = empty.substr(0, empty.size() - 4 - 4 - 8);   // up to the time it was written
    if (d[0] & 1)
        snap.append(empty, snap.size(), 8);                         // that time too, when the input says
    snap.append(reinterpret_cast<const char*>(d + 1), n - 1);
    const uint32_t sum = socketley::crc::crc32c(static_cast<const void*>(snap.data()), snap.size());
    snap.append(reinterpret_cast<const char*>(&sum), 4);
    const long kept = c1.restore(snap, now, 1'800'000'000);
    if (kept < 0)
        return;
    FUZZ_CHECK(static_cast<size_t>(kept) <= n, "a restore that kept more entries than its bytes could hold");
    ask_some(c1, now);
    const std::string again = c1.snapshot(now, 1'800'000'000);
    region r2;
    if (!r2.base || !dn::cache::format(r2.base, r2.len))
        return;
    dn::cache c2;
    if (!c2.attach(r2.base, r2.len, 0))
        return;
    // An entry a later one evicted is not in the snapshot, so no more come back than were kept, and none is refused.
    const long kept2 = c2.restore(again, now, 1'800'000'000);
    FUZZ_CHECK(kept2 >= 0 && kept2 <= kept, "a snapshot of what a restore kept that does not restore");
}

void laid_over(const uint8_t* d, size_t n)
{
    region r;
    if (!r.base || !dn::cache::format(r.base, r.len))
        return;
    std::memcpy(r.base, d, std::min(n, r.len));
    dn::cache c;
    if (!c.attach(r.base, r.len, 0))
        return;
    const uint32_t now = 1000;
    ask_some(c, now);
    // An answer of one A record, put in and asked again.
    std::string sections("\xc0\x0c\x00\x01\x00\x01\x00\x00\x01\x2c\x00\x04\x0a\x00\x00\x01", 16);
    const uint16_t ttl_at[] = {6};
    dn::cache::entry_in e;
    e.an = 1;
    e.sections = sections;
    e.ttl_at = ttl_at;
    e.ttl_count = 1;
    e.ttl = 300;
    const std::string_view name("\x07""example\x03""com\x00", 13);
    c.insert(dn::cache::key{name, 1, 1, 0, 0, dn::cache::kind::answer}, e, now);
    ask_some(c, now);
    (void)c.snapshot(now, 1'800'000'000);
    c.flush_name(name);
    c.flush_all();
    ask_some(c, now + 10);
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    fuzz::current_data() = data;
    fuzz::current_size() = size;
    if (size < 1 || size > (1u << 20))
        return 0;
    if ((data[0] & 1) == 0)
    {
        if (size >= 2)
            restored(data + 1, size - 1);
    }
    else
        laid_over(data + 1, size - 1);
    return 0;
}
