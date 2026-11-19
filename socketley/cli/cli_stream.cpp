// `socketley stream dump <segment>`: a stream's segment file read without a daemon, a batch a line as kafka-dump-log.sh
// prints it, and with --records each record of an uncompressed batch.
#include "cli.h"

#include <cstdio>
#include <iostream>
#include <string>
#include <string_view>

#include "../shared/persist/read_file.h"
#include "../shared/persist/segment_log_batch.h"
#include "../shared/runtime/command_usage.h"

namespace
{

std::string printable(std::string_view s)
{
    std::string out;
    for (const unsigned char c : s.substr(0, 200))
    {
        if (c >= 0x20 && c < 0x7f && c != '\\')
            out += static_cast<char>(c);
        else
        {
            char b[5];
            std::snprintf(b, sizeof b, "\\x%02x", c);
            out += b;
        }
    }
    return s.size() > 200 ? out + "..." : out;
}

const char* codec_name(socketley::seglog::codec c)
{
    switch (c)
    {
        case socketley::seglog::codec::none: return "none";
        case socketley::seglog::codec::gzip: return "gzip";
        case socketley::seglog::codec::snappy: return "snappy";
        case socketley::seglog::codec::lz4: return "lz4";
        case socketley::seglog::codec::zstd: return "zstd";
    }
    return "unknown";
}

}   // namespace

int cli_stream_dump(int argc, char** argv)
{
    namespace sl = socketley::seglog;
    if (argc < 4 || argc > 5 || (argc == 5 && std::string_view(argv[4]) != "--records"))
    {
        std::cout << "usage: socketley stream dump <segment file> [--records]\n";
        return 1;
    }
    const bool records = argc == 5;
    std::string data, why;
    if (!socketley::read_file(argv[3], data, {.max_bytes = 4ull << 30}, &why))
    {
        std::cout << why << "\n";
        return 1;
    }
    std::cout << "Dumping " << argv[3] << "\n";
    size_t at = 0;
    uint64_t batches = 0, bad_crc = 0;
    while (at < data.size())
    {
        sl::batch_view b;
        const char* reason = nullptr;
        if (!sl::batch_view::parse(data.data() + at, data.size() - at, b, reason))
        {
            std::cout << "at position " << at << ": " << reason << "; " << data.size() - at << " bytes left unread\n";
            return 2;
        }
        const bool crc = b.crc_ok(data.data() + at);
        bad_crc += crc ? 0 : 1;
        ++batches;
        std::cout << "baseOffset: " << b.base_offset << " lastOffset: " << b.last_offset() << " count: " << b.record_count
                  << " baseSequence: " << b.base_sequence << " lastSequence: "
                  << (b.base_sequence < 0 ? -1 : b.base_sequence + b.last_offset_delta) << " producerId: " << b.producer_id
                  << " producerEpoch: " << b.producer_epoch << " partitionLeaderEpoch: " << b.leader_epoch
                  << " isTransactional: " << (b.transactional() ? "true" : "false")
                  << " isControl: " << (b.control() ? "true" : "false") << " position: " << at << " "
                  << ((b.attributes & sl::attr::log_append_time) ? "LogAppendTime" : "CreateTime") << ": " << b.max_ts
                  << " size: " << b.size() << " magic: 2 compresscodec: " << codec_name(b.compression())
                  << " crc: " << b.crc << " isvalid: " << (crc ? "true" : "false") << "\n";
        if (records)
            sl::for_each_record(data.data() + at, b, [](const sl::record_view& r) {
                std::cout << "| offset: " << r.offset << " " << "timestamp: " << r.timestamp << " keySize: "
                          << (r.key_null ? -1 : static_cast<int64_t>(r.key.size())) << " valueSize: "
                          << (r.value_null ? -1 : static_cast<int64_t>(r.value.size())) << " headerKeys: [";
                for (size_t i = 0; i < r.headers.size(); ++i)
                    std::cout << (i ? "," : "") << printable(r.headers[i].key);
                std::cout << "] key: " << (r.key_null ? std::string("null") : printable(r.key))
                          << " payload: " << (r.value_null ? std::string("null") : printable(r.value)) << "\n";
            });
        at += b.size();
    }
    return bad_crc ? 2 : 0;
}
