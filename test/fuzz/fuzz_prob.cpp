// Fuzz target: the probabilistic types' binary forms (socketley/shared/prob/): the SCANDUMP header and chunks that
// BF.LOADCHUNK and CF.LOADCHUNK take from a client, and each type's own serial form, which RESTORE takes from one.
//
// Reachable by any client of a cache: LOADCHUNK's header and chunks are arguments, and a DUMP payload handed to
// RESTORE is decoded by the type it names.
//
// The first byte picks the reader: 0 a Bloom header, 1 a cuckoo header, 2 to 6 the serial form of a Bloom filter, a
// cuckoo filter, a count-min sketch, a top-k and a t-digest, 7 a run of doubles a t-digest takes in.
//
// What must hold, beside no report from the sanitizers:
//
//   * A header taken makes a filter whose own header is the same bytes, and whose chunks load back where they came.
//   * A serial form taken writes the same bytes again, and the value it made takes items and answers after.
//   * A t-digest's quantiles stay within its least and greatest value and rise with the quantile asked.

#include "fuzz_common.h"
#include "shared/prob/bloom.h"
#include "shared/prob/cuckoo.h"
#include "shared/prob/sketch.h"
#include "shared/prob/tdigest.h"

#include <cmath>
#include <cstring>
#include <string>
#include <string_view>

namespace sp = socketley::prob;

namespace
{

// The most bytes a growth may ask for here; the cache checks a growth against maxmemory before it adds.
constexpr uint64_t grow_cap = uint64_t{1} << 24;

void bloom_header(std::string_view in)
{
    sp::scaling_bloom f;
    if (!f.load_header(in, 1 << 20)) return;
    std::string again;
    f.dump_header(again);
    FUZZ_CHECK(again == in, "a Bloom header written back is the one read");
    std::string_view chunk = f.chunk_at(1);
    int64_t cursor = 1;
    for (int i = 0; i < 4 && !chunk.empty(); ++i)
    {
        const std::string copy(chunk);
        cursor += static_cast<int64_t>(copy.size());
        FUZZ_CHECK(f.load_chunk(cursor, copy) == sp::scaling_bloom::load_error::none, "a chunk loads where it came");
        chunk = f.chunk_at(cursor);
    }
    // A grown layer is sized from the header's own capacity, which a forged header may make enormous.
    if (f.growth_due() > grow_cap) return;
    const auto r = f.add(sp::bloom_hash_of("item"));
    if (r == sp::scaling_bloom::added::yes || r == sp::scaling_bloom::added::present)
        FUZZ_CHECK(f.contains(sp::bloom_hash_of("item")), "an item added is found");
}

void cuckoo_header(std::string_view in)
{
    sp::cuckoo_filter f;
    if (!f.load_header(in, 1 << 20)) return;
    std::string again;
    f.dump_header(again);
    FUZZ_CHECK(again == in, "a cuckoo header written back is the one read");
    const std::string_view chunk = f.chunk_at(1);
    FUZZ_CHECK(!chunk.empty(), "a filter's first table is its first chunk");
    const std::string copy(chunk);
    FUZZ_CHECK(f.load_chunk(1 + static_cast<int64_t>(copy.size()), copy), "a chunk loads where it came");
    const sp::cuckoo_hash h = sp::cuckoo_hash_of("item");
    if (f.growth_bytes() > grow_cap) return;
    if (f.insert(h, 4) == sp::cuckoo_filter::added::yes) FUZZ_CHECK(f.contains(h), "an item added is found");
    f.remove(h);
    f.compact();
}

template <class T>
void round_trip(std::string_view in, T& v)
{
    if (!v.decode(in)) return;
    std::string out;
    v.encode(out);
    FUZZ_CHECK(out == in, "a serial form written back is the one read");
}

void tdigest_values(std::string_view in)
{
    sp::tdigest d;
    d.init(1 + static_cast<int64_t>(in.empty() ? 0 : static_cast<uint8_t>(in[0]) % 64));
    for (size_t i = 1; i + 8 <= in.size(); i += 8)
    {
        double v;
        std::memcpy(&v, in.data() + i, 8);
        if (std::isfinite(v)) d.add(v);
    }
    d.compress();
    if (d.merged == 0) return;
    double last = -HUGE_VAL;
    for (int k = 0; k <= 10; ++k)
    {
        const double q = d.quantile(k / 10.0);
        FUZZ_CHECK(q >= d.min && q <= d.max, "a quantile lies within the values");
        FUZZ_CHECK(q >= last || std::isinf(q - last), "quantiles rise with the quantile asked");
        last = q;
    }
    const double c = d.cdf((d.min + d.max) / 2);
    FUZZ_CHECK(!(c < 0) && !(c > 1), "a cdf is a fraction");
    d.trimmed_mean(0.1, 0.9);
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    fuzz::set_current(data, size);
    if (size < 1) return 0;
    const std::string_view in(reinterpret_cast<const char*>(data) + 1, size - 1);
    switch (data[0] % 8)
    {
        case 0: bloom_header(in); break;
        case 1: cuckoo_header(in); break;
        case 2:
        {
            sp::scaling_bloom v;
            round_trip(in, v);
            if (!v.layers.empty() && v.decode(in) && v.growth_due() <= grow_cap) v.add(sp::bloom_hash_of("x"));
            break;
        }
        case 3:
        {
            sp::cuckoo_filter v;
            round_trip(in, v);
            if (!v.filters.empty() && v.decode(in) && v.growth_bytes() <= grow_cap)
                v.insert(sp::cuckoo_hash_of("x"), 2);
            break;
        }
        case 4:
        {
            sp::count_min v;
            round_trip(in, v);
            if (v.decode(in))
            {
                uint64_t est = 0;
                v.incrby("x", 3, est);
                v.query("x");
            }
            break;
        }
        case 5:
        {
            // A top-k's heap is sized by its k alone, so a large one is costly without being interesting.
            if (in.size() >= 4 && (static_cast<uint8_t>(in[2]) | static_cast<uint8_t>(in[3]))) break;
            sp::top_k v;
            round_trip(in, v);
            if (v.decode(in) && v.k)
            {
                std::string out;
                v.add("x", 2, out);
                v.list();
                v.count("x");
            }
            break;
        }
        case 6:
        {
            sp::tdigest v;
            round_trip(in, v);
            if (v.decode(in))
            {
                v.add(1.5);
                v.compress();
                v.quantile(0.5);
            }
            break;
        }
        default: tdigest_values(in); break;
    }
    return 0;
}
