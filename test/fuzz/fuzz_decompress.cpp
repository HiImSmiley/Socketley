// Fuzz target: the decoders a Kafka batch's records are opened by (shared/util/gzip, snappy, lz4, zstd) and the
// segment log's open_records that routes a batch to them.
//
// The first byte chooses: 0 gzip, 1 snappy (either framing), 2 lz4 frames, 3 zstd, all opened with a limit of
// 256 KiB; 4 the rest compressed by this tree's own snappy, lz4 block and gzip writers and opened again; 5 the rest as
// a batch's records with the codec of byte 1, wrapped in a header and opened through open_records.
//
// Properties checked, beyond "did it crash":
//   * nothing opens to more than the limit it was given, refused or not;
//   * what is opened once opens to the same bytes again (no decoder keeps state between calls);
//   * what the writers compress opens to exactly itself, through the block, the frame and the gzip member.
#include "fuzz_common.h"
#include "shared/persist/segment_log_codec.h"
#include "shared/util/deflate.h"
#include "shared/util/gzip.h"
#include "shared/util/lz4.h"
#include "shared/util/snappy.h"
#include "shared/util/zstd.h"

#include <string>
#include <string_view>

namespace
{

constexpr size_t limit = 256u << 10;

bool open_with(uint8_t which, std::string_view in, std::string& out)
{
    switch (which)
    {
        case 0: return socketley::gzip::decompress(in, out, limit);
        case 1: return socketley::snappy::decompress_java(in, out, limit);
        case 2: return socketley::lz4::decompress_frames(in, out, limit);
        default: return socketley::zstd::decompress(in, out, limit);
    }
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    fuzz::set_current(data, size);
    if (size < 1)
        return 0;
    const uint8_t which = data[0] % 6;
    const std::string_view in(reinterpret_cast<const char*>(data + 1), size - 1);
    if (which < 4)
    {
        std::string out, again;
        const bool ok = open_with(which, in, out);
        FUZZ_CHECK(out.size() <= limit + 1, "a decoder held more than its limit");
        const bool ok2 = open_with(which, in, again);
        FUZZ_CHECK(ok == ok2 && (!ok || out == again), "the same bytes opened two ways");
        return 0;
    }
    if (which == 4)
    {
        std::string packed, back;
        socketley::snappy::compress(in, packed);
        FUZZ_CHECK(packed.size() <= socketley::snappy::bound(in.size()), "snappy wrote past its bound");
        FUZZ_CHECK(socketley::snappy::decompress_java(packed, back, in.size()) && back == in, "snappy did not open to itself");
        std::string block(socketley::lz4::bound(in.size()), '\0');
        block.resize(socketley::lz4::compress(reinterpret_cast<const uint8_t*>(in.data()), in.size(),
                                              reinterpret_cast<uint8_t*>(block.data())));
        back.assign(in.size(), '\0');
        FUZZ_CHECK(socketley::lz4::decompress(reinterpret_cast<const uint8_t*>(block.data()), block.size(),
                                              reinterpret_cast<uint8_t*>(back.data()), back.size()) ==
                       static_cast<long>(in.size()) && back == in,
                   "lz4 did not open to itself");
        back.clear();
        FUZZ_CHECK(socketley::gzip::decompress(socketley::gzip_of(in, socketley::deflater::effort::fast), back, in.size()) &&
                       back == in,
                   "gzip did not open to itself");
        return 0;
    }
    if (size < 2)
        return 0;
    namespace sl = socketley::seglog;
    std::string b(sl::batch_header, '\0');
    b += std::string_view(reinterpret_cast<const char*>(data + 2), size - 2);
    sl::store_be32(b.data() + 8, static_cast<int32_t>(b.size() - sl::batch_prefix));
    b[16] = 2;
    b[22] = static_cast<char>(data[1] & 7);
    b[60] = static_cast<char>(data[1] >> 3);
    sl::reseal(b.data(), static_cast<uint32_t>(b.size()));
    sl::batch_view v;
    const char* why = nullptr;
    if (!sl::batch_view::parse(b.data(), b.size(), v, why))
        return 0;
    std::string buf;
    std::string_view records;
    if (sl::open_records(b.data(), v, buf, records, why, limit))
    {
        FUZZ_CHECK(records.size() <= std::max<size_t>(limit, b.size()), "records past the limit");
        sl::for_each_record(b.data(), v, [&](const sl::record_view& r) {
            FUZZ_CHECK(r.key.size() <= records.size() && r.value.size() <= records.size(), "a record past its batch");
        }, records);
    }
    return 0;
}
