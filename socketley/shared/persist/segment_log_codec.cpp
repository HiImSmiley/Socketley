#include "segment_log_codec.h"

#include "../util/deflate.h"
#include "../util/gzip.h"
#include "../util/lz4.h"
#include "../util/snappy.h"
#include "../util/zstd.h"

namespace socketley::seglog
{

bool open_records(const char* batch, const batch_view& b, std::string& buf, std::string_view& records, const char*& why,
                  size_t limit)
{
    const std::string_view in(batch + batch_header, b.size() - batch_header);
    if (b.compression() == codec::none)
    {
        records = in;
        return true;
    }
    buf.clear();
    bool ok = false;
    switch (b.compression())
    {
        case codec::gzip: ok = gzip::decompress(in, buf, limit); break;
        case codec::snappy: ok = snappy::decompress_java(in, buf, limit); break;
        case codec::lz4: ok = lz4::decompress_frames(in, buf, limit); break;
        case codec::zstd: ok = zstd::decompress(in, buf, limit); break;
        default: why = "a compression codec Kafka does not have"; return false;
    }
    if (!ok)
    {
        why = "the batch's compressed records do not open, or open past what a batch may hold";
        return false;
    }
    records = buf;
    return true;
}

bool compress_records(codec& c, std::string_view in, std::string& out)
{
    out.clear();
    switch (c)
    {
        case codec::none: out.assign(in); return true;
        case codec::gzip: out = gzip_of(in, deflater::effort::fast); return true;
        case codec::snappy: snappy::compress_java(in, out); return true;
        case codec::zstd: c = codec::lz4; [[fallthrough]];
        case codec::lz4: lz4::compress_frame(in, out); return true;
    }
    return false;
}

}   // namespace socketley::seglog
