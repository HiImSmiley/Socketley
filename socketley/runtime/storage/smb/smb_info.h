#pragma once
// The information classes an SMB server answers with (MS-FSCC 2.4, 2.5): a directory listing's entries, a file's
// QUERY_INFO classes and a file system's, each laid out as Windows lays it out, names in UTF-16LE.
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "smb_codec.h"

namespace socketley::storage::smb
{

// File information classes.
inline constexpr uint8_t fi_directory = 1, fi_full_directory = 2, fi_both_directory = 3, fi_basic = 4,
                         fi_standard = 5, fi_internal = 6, fi_ea = 7, fi_access = 8, fi_name = 9, fi_rename = 10,
                         fi_names = 12, fi_disposition = 13, fi_position = 14, fi_mode = 16, fi_alignment = 17,
                         fi_all = 18, fi_allocation = 19, fi_end_of_file = 20, fi_alternate_name = 21,
                         fi_stream = 22, fi_network_open = 34, fi_attribute_tag = 35, fi_id_both_directory = 37,
                         fi_id_full_directory = 38, fi_normalized_name = 48, fi_disposition_ex = 64, fi_posix = 100,
                         // A file's extended attributes, as a list of FILE_FULL_EA_INFORMATION (MS-FSCC 2.4.15).
                         fi_full_ea = 15;
// File system information classes.
inline constexpr uint8_t fs_volume = 1, fs_size = 3, fs_device = 4, fs_attribute = 5, fs_control = 6,
                         fs_full_size = 7, fs_object_id = 8, fs_sector_size = 11,
                         // SMB3 POSIX's FileFsPosixInformation (Samba's SMB2_FS_POSIX_INFORMATION_INTERNAL): statfs(2).
                         fs_posix = 100;

// One name of a listing, or the file a QUERY_INFO asks of.
struct info_entry
{
    std::string name;
    file_basics basics;
    // Apple's READ_DIR_ATTR (AAPL): EaSize carries the maximal access, the 8.3 name's room the resource fork's length
    // and the compressed FinderInfo (16 bytes), in a FileIdBothDirectoryInformation listing.
    bool        aapl{false};
    uint32_t    max_access{0};
    uint64_t    rsrc_len{0};
    std::string finder16;
    uint64_t    file_id{0};
    bool        directory{false};
    bool        delete_pending{false};
    // A reparse point's tag (IO_REPARSE_TAG_SYMLINK for a symbolic link), 0 for none: a listing's EaSize and
    // FileAttributeTagInformation carry it.
    uint32_t    reparse_tag{0};
    uint32_t    access{0};
    // The byte offset its client keeps on the handle (FilePositionInformation).
    uint64_t    position{0};
    // The POSIX extensions' view (class 100, the POSIX create context): permission bits and the owner's ids, shown as
    // the Unix SIDs S-1-22-1-<uid> and S-1-22-2-<gid>.
    uint32_t    posix_mode{0};
    uint32_t    uid{1000}, gid{1000};
};

// The POSIX create context's answer and the tail of class 100: links, reparse tag, mode, owner and group SIDs.
std::string posix_tail(const info_entry& e);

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

// ─── Security descriptors (MS-DTYP 2.4), self-relative, as QUERY_INFO/SET_INFO SECURITY carry them ─────────────
// A SID: its identifier authority (1 the world, 5 NT) and sub-authorities, at most 15.
struct sid
{
    uint64_t authority{0};
    std::vector<uint32_t> subs;
    bool operator==(const sid&) const = default;
};
// An ACE: ACCESS_ALLOWED (0) or ACCESS_DENIED (1) with its mask and SID; any other type is kept by its type alone.
struct ace
{
    uint8_t  type{0};
    uint8_t  flags{0};
    uint32_t mask{0};
    sid      who;
};
struct security_desc
{
    uint16_t control{0};
    bool     has_owner{false}, has_group{false}, has_dacl{false}, has_sacl{false};
    sid      owner, group;
    std::vector<ace> dacl;
};
// SECURITY_INFORMATION bits a query or a set names (MS-DTYP 2.4.7).
inline constexpr uint32_t sec_owner = 1, sec_group = 2, sec_dacl = 4, sec_sacl = 8;
inline constexpr uint8_t ace_allowed = 0, ace_denied = 1;
inline constexpr uint8_t ace_object_inherit = 1, ace_container_inherit = 2;
inline constexpr uint16_t se_dacl_present = 0x0004, se_self_relative = 0x8000;
// FILE_GENERIC_READ|EXECUTE, Modify (read, write, delete), Full Control.
inline constexpr uint32_t mask_read = 0x001200A9, mask_modify = 0x001301BF, mask_full = 0x001F01FF;

std::string sid_bytes(const sid& s);
std::string sid_text(const sid& s);
// The parts of `d` that `additional` names (owner, group, DACL; a SACL is never given), self-relative.
std::string build_security(const security_desc& d, uint32_t additional);
// A self-relative descriptor read whole, every offset and size checked; false for anything malformed.
bool parse_security(std::string_view in, security_desc& out);
// Whether two descriptors say the same in the parts `additional` names: the same owner, group, and the same ACEs
// (type, mask, SID) in any order and of any inheritance flags.
bool same_security(const security_desc& a, const security_desc& b, uint32_t additional);

}   // namespace socketley::storage::smb
