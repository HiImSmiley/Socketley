#pragma once
// Names as a file protocol writes them and keys as the store keeps them: a path under a share made a key (NFC, '/'
// between names, the share's prefix in front), a name refused that no file system would hold, and the wildcards of
// Windows (MS-FSA 2.1.4.4) a directory listing is asked with.
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include <openssl/sha.h>

#include "fs_types.h"

namespace socketley::fs
{

// A key's names and a share's are at most this long, as NTFS and ext4 hold a name, in bytes of UTF-8.
inline constexpr size_t name_max = 255;

// Whether one name may be a file's or a folder's: not empty, not "." or "..", well-formed UTF-8, no '/', no NUL
// and no other control character, and at most name_max bytes.
fs_err check_name(std::string_view name);

// The key `path` names under a share whose keys begin with `prefix` ("" or ending in '/'): its names split at `sep`
// ('\' for SMB, '/' for the rest), each checked, made NFC, joined by '/', a folder's with a '/' after it. An empty
// path is the share's root, the prefix itself. `too_long` when the key would pass the store's 1024 bytes.
fs_err path_to_key(std::string_view path, char sep, std::string_view prefix, bool folder, std::string& key);

// A Windows client's path as path_to_key takes it, '/' between its names: "name::$DATA" is the file itself, a named
// stream (a ':' in a name) or a '/' is name_invalid, since streams are no keys (share_P76 9.4), and each character
// Services for Macintosh writes in U+F001..U+F029 is the one it stands for (" * : < > ? \ | and a last space or period).
fs_err windows_path(std::string_view path, std::string& out);
// As windows_path, a last name of `name:stream[:$DATA]` naming a stream of the file (an alternate data stream), its
// name in `stream`; empty for the file's own bytes.
fs_err windows_path(std::string_view path, std::string& out, std::string& stream);

// A key's name as a Windows client is given it, each character no Windows name holds written as SFM writes it; empty
// when the name cannot be given at all: one check_name refuses, or one holding U+F001..U+F029 itself, which would
// open another key.
std::string windows_name(std::string_view name);

// The id of a file the file layer has not recorded one for (share_P76 8.2.1): the first 64 bits of
// SHA-256(bucket, 0, key), never 0. A file keeps the id it had when it is first changed or renamed.
inline uint64_t default_file_id(std::string_view bucket, std::string_view key)
{
    std::string in;
    in.reserve(bucket.size() + 1 + key.size());
    in.append(bucket);
    in.push_back('\0');
    in.append(key);
    unsigned char md[SHA256_DIGEST_LENGTH];
    ::SHA256(reinterpret_cast<const unsigned char*>(in.data()), in.size(), md);
    uint64_t id = 0;
    for (int i = 0; i < 8; ++i)
        id = id << 8 | md[i];
    return id ? id : 1;
}

// The last name of a key, a folder's without its slash.
std::string_view leaf(std::string_view key);

// Whether `name` matches `pattern` as Windows matches a directory's names: '*' any run, '?' any one character,
// '<' DOS_STAR, '>' DOS_QM and '"' DOS_DOT (a client's own translation of "*.*" and friends), with letters
// compared by simple case folding unless `exact`.
bool dos_match(std::string_view pattern, std::string_view name, bool exact = false);

// dos_match's pattern taken apart once for the many names of a listing; one of more than name_max characters, its
// runs of '*' counted as one, matches nothing.
class dos_pattern
{
public:
    explicit dos_pattern(std::string_view pattern = "*", bool exact = false);
    bool matches(std::string_view name);

private:
    std::vector<uint32_t> m_p, m_fold, m_n, m_nf;
    std::vector<uint8_t> m_row, m_next;
    bool m_all{false}, m_none{false}, m_plain{false}, m_exact{false};
};

// Seconds since 1970 and the nanoseconds past them as ns since 1970, held to what 64 bits of ns hold (1677 to 2262)
// rather than wrapped: a client's seconds (scp's T record, rsync's, NFS's nfstime4) are any 64-bit number.
inline int64_t ns_of_seconds(int64_t secs, int64_t ns = 0)
{
    constexpr int64_t lim = INT64_MAX / 1000000000 - 1;
    secs = secs > lim ? lim : secs < -lim ? -lim : secs;
    return secs * 1000000000 + ns;
}

// Windows FILETIME (100 ns since 1601) from milliseconds since 1970, and back.
inline constexpr uint64_t filetime_epoch = 116444736000000000ull;
// A time before 1970 is a negative count of ms (a file dated 1968 keeps its date); 0 is 1970 itself.
inline uint64_t filetime_of_ms(int64_t ms)
{
    if (ms >= 0)
        return filetime_epoch + static_cast<uint64_t>(ms) * 10000;
    const uint64_t back = static_cast<uint64_t>(-(ms + 1)) + 1;
    return back >= filetime_epoch / 10000 ? 0 : filetime_epoch - back * 10000;
}
inline int64_t ms_of_filetime(uint64_t ft)
{
    return ft >= filetime_epoch ? static_cast<int64_t>((ft - filetime_epoch) / 10000)
                                : -static_cast<int64_t>((filetime_epoch - ft + 9999) / 10000);
}

// A snapshot's name as SMB gives it (MS-SMB2 2.2.32.2, "@GMT-YYYY.MM.DD-HH.MM.SS", UTC) for ms since 1970, and back:
// false for anything not exactly that.
std::string gmt_token(int64_t ms);
// The second a snapshot of a version made at `ms` is named by: the next whole one, so its @GMT path (which names the
// state at the start of that second) holds the version itself, not the one before it.
inline int64_t gmt_second_of(int64_t ms)
{
    return (ms + 999) / 1000 * 1000;
}
bool parse_gmt_token(std::string_view s, int64_t& ms);
// A path's "@GMT-..." component taken out of it (as Samba's and Windows' clients put one anywhere in a path), with the
// time it names; false, the path as it was, when it has none.
bool strip_gmt_token(std::string& path, char sep, int64_t& ms);

}   // namespace socketley::fs
