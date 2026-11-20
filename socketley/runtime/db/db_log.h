#pragma once
// The db runtime's files are shared/persist/segment_log_files' segments in db's layout: a header and records, each
// `u32 length | u32 crc32 | payload`, a torn tail of the newest segment cut at the start, as is the room of zeros it
// was given ahead of its records, and damage anywhere else refusing the start.
#include <string>
#include <vector>

#include "../../shared/persist/segment_log_files.h"

namespace socketley::db
{

// Where a document's JSON lies: a segment, the offset of its first byte, its length; segment 0 is nowhere.
using location = persist::segment_location;

inline constexpr persist::segment_layout db_layout{{'S', 'K', 'L', 'D', 'B', 'S', 'G', '1'},
                                                   64ull << 20,   // past this the newest segment is closed
                                                   4ull << 20,    // the room of zeros made ahead at a time
                                                   64u << 20,     // the largest record
                                                   "a db runtime"};

class seglog : public persist::segment_files
{
public:
    static constexpr const char* magic = db_layout.magic;
    static constexpr size_t max_record = db_layout.max_record;
    static constexpr uint64_t segment_bytes = db_layout.segment_bytes;

    seglog() : persist::segment_files(db_layout) {}

    static bool write_file(const std::string& path, const std::vector<std::string>& payloads, std::vector<uint64_t>& offs,
                           std::string& why)
    {
        return persist::segment_files::write_file(db_layout, path, payloads, offs, why);
    }
    static bool scan_file(const std::string& path, const visitor& each, bool cut_torn_tail, std::string& why)
    {
        return persist::segment_files::scan_file(db_layout, path, each, cut_torn_tail, why);
    }
};

}   // namespace socketley::db
