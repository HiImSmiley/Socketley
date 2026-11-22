#pragma once
// The information classes an SMB server answers with (MS-FSCC 2.4, 2.5): a directory listing's entries, a file's
// QUERY_INFO classes and a file system's, each laid out as Windows lays it out, names in UTF-16LE.
#include <cstdint>
#include <string>
#include <string_view>

#include "smb_codec.h"

namespace socketley::storage::smb
{

// File information classes.
inline constexpr uint8_t fi_directory = 1, fi_full_directory = 2, fi_both_directory = 3, fi_basic = 4,
                         fi_standard = 5, fi_internal = 6, fi_ea = 7, fi_access = 8, fi_name = 9, fi_rename = 10,
                         fi_names = 12, fi_disposition = 13, fi_position = 14, fi_mode = 16, fi_alignment = 17,
                         fi_all = 18, fi_allocation = 19, fi_end_of_file = 20, fi_stream = 22,
                         fi_network_open = 34, fi_attribute_tag = 35, fi_id_both_directory = 37,
                         fi_id_full_directory = 38, fi_disposition_ex = 64,
                         // A file's extended attributes, as a list of FILE_FULL_EA_INFORMATION (MS-FSCC 2.4.15).
                         fi_full_ea = 15;
// File system information classes.
inline constexpr uint8_t fs_volume = 1, fs_size = 3, fs_device = 4, fs_attribute = 5, fs_full_size = 7,
                         fs_object_id = 8, fs_sector_size = 11;

// One name of a listing, or the file a QUERY_INFO asks of.
struct info_entry
{
    std::string name;
    file_basics basics;
    uint64_t    file_id{0};
    bool        directory{false};
    bool        delete_pending{false};
    uint32_t    access{0};
};

bool listing_class(uint8_t info_class);
// Appends `e` to a listing of `info_class` that is at most `max` bytes, NextEntryOffset of the one before set and
// each entry 8-byte aligned; false, `out` as it was, when it would not fit. `last` is where the last entry begins.
bool append_entry(std::string& out, size_t& last, uint8_t info_class, const info_entry& e, uint32_t max);

// A file's QUERY_INFO answer of `info_class`, empty for one this server does not give (STATUS_INVALID_INFO_CLASS).
// `path` is its name from the share's root, '\'-separated, which FileNameInformation and FileAllInformation carry.
std::string file_info(uint8_t info_class, const info_entry& e, std::string_view path);

// What a file system's QUERY_INFO answers are made of.
struct volume
{
    std::string label;
    uint32_t    serial{0};
    uint64_t    created{0};
    // In units of 4 KiB, as a client multiplies them back.
    uint64_t    total_units{0};
    uint64_t    free_units{0};
    uint64_t    caller_free_units{0};
};
std::string fs_info(uint8_t info_class, const volume& v);

}   // namespace socketley::storage::smb
