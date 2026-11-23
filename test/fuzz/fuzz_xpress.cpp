// Fuzz target: the [MS-XCA] decoders of SMB compression (shared/util/xpress), which a client's WRITE reaches before
// anything checks it, and the writers the server answers READs with.
//
// The first byte chooses the algorithm (LZNT1, plain LZ77, LZ77+Huffman, Pattern_V1) or a round trip; the next three
// the size the stream must open to, up to 1 MiB, the way an SMB2 COMPRESSION_TRANSFORM_HEADER names it.
//
// Properties checked, beyond "did it crash":
//   * a decoder never writes past the size it was given (a guard byte after it stays);
//   * the same bytes open the same way twice;
//   * what plain LZ77 and LZ77+Huffman make of the input opens to exactly the input.
#include "fuzz_common.h"
#include "shared/util/xpress.h"

#include <vector>

using namespace socketley::xpress;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    fuzz::set_current(data, size);
    if (size < 4)
        return 0;
    const uint8_t which = data[0] % 5;
    const size_t want = (static_cast<size_t>(data[1]) | static_cast<size_t>(data[2]) << 8 |
                         static_cast<size_t>(data[3] & 0x0F) << 16);
    const uint8_t* in = data + 4;
    const size_t n = size - 4;
    if (which < 4)
    {
        static const algorithm algs[] = {algorithm::lznt1, algorithm::lz77, algorithm::lz77_huffman,
                                         algorithm::pattern_v1};
        std::vector<uint8_t> a(want + 1, 0xA5), b(want + 1, 0x5A);
        const bool ok = decompress(algs[which], in, n, a.data(), want);
        FUZZ_CHECK(a[want] == 0xA5, "a decoder wrote past the size it was given");
        const bool ok2 = decompress(algs[which], in, n, b.data(), want);
        FUZZ_CHECK(ok == ok2, "the same bytes opened one way and not the other");
        FUZZ_CHECK(!ok || std::equal(a.begin(), a.end() - 1, b.begin()), "the same bytes opened to two outputs");
        return 0;
    }
    std::vector<uint8_t> c(lz77_bound(n)), back(n + 1);
    c.resize(lz77_compress(in, n, c.data()));
    FUZZ_CHECK(decompress(algorithm::lz77, c.data(), c.size(), back.data(), n) && std::equal(in, in + n, back.begin()),
               "plain LZ77 did not open to what it was made of");
    std::vector<uint8_t> h(n * 2 + 1024);
    h.resize(huffman_compress(in, n, h.data(), h.size()));
    FUZZ_CHECK(!h.empty(), "LZ77+Huffman did not fit twice its input");
    FUZZ_CHECK(decompress(algorithm::lz77_huffman, h.data(), h.size(), back.data(), n) &&
                   std::equal(in, in + n, back.begin()),
               "LZ77+Huffman did not open to what it was made of");
    return 0;
}
