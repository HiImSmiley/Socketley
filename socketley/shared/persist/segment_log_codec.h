#pragma once
// A batch's records whatever its codec: the batch's own bytes when uncompressed, else opened by gzip, snappy (either
// framing), lz4 (the frame, KIP-57) or zstd, bounded so that no batch makes the reader hold more than it allows.
#include <cstddef>
#include <string>
#include <string_view>

#include "segment_log_batch.h"

namespace socketley::seglog
{

// What a batch's records may open to: max.message.bytes bounds the compressed batch a client sends, not this.
inline constexpr size_t open_limit = 64u << 20;

// The records of batch `b` at `batch` into `records`: a view of the batch itself, or of `buf` it was opened into.
// False, `why` saying so, for a codec Kafka does not have, bytes that do not open, or more than `limit` opened.
bool open_records(const char* batch, const batch_view& b, std::string& buf, std::string_view& records, const char*& why,
                  size_t limit = open_limit);

// `in`, a batch's records, compressed with `c` into `out`: gzip, snappy-java's framing (what the Java client reads),
// lz4's frame (KIP-57). zstd has no writer here and is written as lz4, which `c` then says. False only for a codec
// Kafka does not have.
bool compress_records(codec& c, std::string_view in, std::string& out);

// Every record of `b`, opened first when compressed: false as for_each_record and open_records are.
template <class F>
bool for_each_record_opened(const char* batch, const batch_view& b, std::string& buf, F&& fn, const char*& why)
{
    std::string_view records;
    if (!open_records(batch, b, buf, records, why))
        return false;
    if (!for_each_record(batch, b, std::forward<F>(fn), records))
    {
        why = "a record of the batch is cut off, or the batch holds another count of them";
        return false;
    }
    return true;
}

}   // namespace socketley::seglog
