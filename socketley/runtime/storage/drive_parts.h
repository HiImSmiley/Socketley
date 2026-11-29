#pragma once
// What a network drive's commits need of an object beyond its header: the digests of its fixed parts, so a commit hashes
// again only the parts it touched, and the journal of a commit made in place, so a crash leaves the old bytes or the new.
//
// ─── PARTS ──────────────────────────────────────────────────────────────────
// An object a drive writes is cut into parts of drive_part_size(size) bytes, the last shorter, and carries a multipart
// ETag over them, md5(md5(part 1) || ... || md5(part N))-N, which S3 clients take for what it is and never for the MD5
// of the body. Its CRC64NVME is of the whole bytes, combined from the parts'. The parts' digests are kept in a file
// beside the object, parts/<hash>, which names the version it was taken of and is trusted for no other.
//
// ─── THE APPLY JOURNAL ──────────────────────────────────────────────────────
// A commit in place first writes, into the bucket's tmp/, `<owner shard>.apply-<random>`:
//   head    magic, the key, the file's inode, the versions it goes from and to (as journal records), the file's length
//           afterwards, and the ranges: file offset and length each, in the order they are written, the header last
//   bytes   each range's bytes, in that order
//   trailer the CRC64NVME of everything before it, and an end magic
// It is synced with its directory before the object's file is touched, applied, synced, and removed. A start applies
// one it finds again, onto a file whose header is still the version it goes from or already the one it goes to.
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "digest.h"
#include "object_format.h"

namespace socketley::storage
{

inline constexpr uint64_t drive_part_bytes = 8ull << 20;
// S3's bound on an object's parts, which the part size doubles to stay within.
inline constexpr uint32_t drive_max_parts = 10000;

// The part size of a drive's object of `size` bytes: 8 MiB, doubled while it would take more than drive_max_parts.
uint64_t drive_part_size(uint64_t size);
// Without the sum that wraps for a size near 2^64, and as wide as the size (audit R12-H2).
inline uint64_t drive_part_count(uint64_t size, uint64_t part)
{
    return size / part + (size % part != 0);
}

struct part_digest
{
    md5_t    md5{};
    uint64_t crc{0};
    bool operator==(const part_digest&) const = default;
};

// Gives `m` the size, multipart ETag, part sizes and whole-object CRC64NVME of `size` bytes in parts of `part` with
// these digests, one per part; an empty object takes the plain MD5 of no bytes.
void set_drive_meta(object_meta& m, uint64_t size, uint64_t part, const std::vector<part_digest>& parts);

// The file of parts' digests for the version `m` is.
std::string encode_part_digests(const object_meta& m, uint64_t part, const std::vector<part_digest>& parts);
// Its digests, when `bytes` is one sound file taken of the version `m` is, whose digests make m's ETag; false otherwise.
bool decode_part_digests(std::string_view bytes, const object_meta& m, uint64_t& part, std::vector<part_digest>& out);
// Where a key's parts' digests are kept, below the bucket's directory.
std::string part_digests_rel_path(std::string_view key);
inline constexpr std::string_view part_digests_dir = "parts";

inline constexpr std::string_view apply_magic     = std::string_view("SKLAPJ\x01\x00", 8);
inline constexpr std::string_view apply_end_magic = std::string_view("SKLAPJ\xff\x00", 8);
// The infix of an apply journal's name in tmp/, after the owner's "<shard>".
inline constexpr std::string_view apply_infix     = ".apply-";

// ─── THE DURABLE JOURNAL ────────────────────────────────────────────────────
// What an NFS COMMIT or a FILE_SYNC WRITE makes durable without a version (fs::staging::make_durable), in the bucket's
// tmp/ as `<owner shard>.durable-<random>`:
//   head     magic, its length, then the key, the inode and device of the object's file it was written over, the
//            version that file is (a journal record), the offset of the bytes in that file; the CRC32C of it all
//   records  appended as the commits come: 'W' an offset into the bytes, a length and the bytes, or 'S' the size the
//            bytes are then (one that grew without a write); each kind, offset, length, bytes and the CRC32C of them
// Synced after each append. A record a crash cut short, or one whose CRC fails, ends it. The commit of the version
// removes it; a reader or opener of the key, or the next start, first makes the version of the object it was written
// over and the records in it, and removes it then. One over a file that is no longer that version is stale and goes.
inline constexpr std::string_view durable_infix = ".durable-";
struct durable_record
{
    char     kind{'W'};
    uint64_t off{0};
    uint64_t len{0};
    uint64_t at{0};   // where its bytes start in the journal
};
struct durable_journal
{
    std::string key;
    uint64_t    ino{0}, dev{0}, data_off{0};
    object_meta base;
    std::vector<durable_record> records;
    uint64_t    end{0};   // the length of the journal's sound part
};
std::string encode_durable_head(std::string_view key, uint64_t ino, uint64_t dev, uint64_t data_off, const object_meta& base);
std::string encode_durable_record(char kind, uint64_t off, std::string_view bytes);
// The journal open on `fd`, its sound records; false where its head is not sound.
bool read_durable_journal(int fd, durable_journal& out);
inline constexpr size_t           apply_trailer_len = 16;

struct apply_range
{
    uint64_t off{0};
    uint64_t len{0};
};

struct apply_plan
{
    std::string key;
    uint64_t    ino{0};
    uint64_t    dev{0};
    object_meta from;
    object_meta to;
    uint64_t    file_len{0};
    std::vector<apply_range> ranges;
};

// A bound on a journal's ranges, which a commit with more of them makes a whole file instead.
inline constexpr uint32_t apply_max_ranges = 1u << 16;

std::string encode_apply_head(const apply_plan& p);
std::string encode_apply_trailer(uint64_t crc);
// The plan of a journal of `total` bytes from a prefix of it that holds its head, and where its ranges' bytes begin;
// false when the head is not whole in `prefix`, or is not one, or its ranges do not fill the journal.
bool decode_apply_head(std::string_view prefix, uint64_t total, apply_plan& out, uint64_t& data_at);
// The same of a whole journal, its trailer checked; false for one that is torn, corrupt or not one.
bool decode_apply(std::string_view whole, apply_plan& out, uint64_t& data_at);
// The same of the journal open on `fd`, read through once.
bool read_apply_journal(int fd, apply_plan& out, uint64_t& data_at);
// Writes the plan's ranges, from the journal open on `jfd`, into the file open on `ffd`, grows the file to the plan's
// length and syncs it (unless `sync` is false): 0, or -errno. `die_after_first` is a test's: the process is killed
// after the first range.
int64_t apply_journal(int jfd, uint64_t data_at, int ffd, const apply_plan& p, bool die_after_first = false,
                      bool sync = true);
// Whether a file whose header says `now` may take the plan: it is the version the plan goes from, or already the one
// it goes to.
bool apply_matches(const apply_plan& p, const object_meta& now);
// Whether the file reads as the version the plan goes to already (its header written, its bytes maybe not all).
bool apply_reaches(const apply_plan& p, const object_meta& now);

// ─── COPIES THAT KEEP HOLES ─────────────────────────────────────────────────
// copy_file_range clones only where the file system shares extents; elsewhere (ext4, tmpfs) it reads a hole as zeros
// and writes them, so a sparse file's copy -- a commit's bytes from the object below, a server-side copy -- would be
// allocated over all of it.

// The data ranges of [start, stop) of `fd`, as offsets from `base`, by SEEK_DATA/SEEK_HOLE; false where the file
// system cannot tell (the caller then says all of it is data).
bool data_ranges(int fd, uint64_t base, uint64_t start, uint64_t stop, std::vector<std::pair<uint64_t, uint64_t>>& out);
// [out, out + len) of `dst` made zeros as a range of no blocks where the file system can (a hole punched), else
// unwritten blocks, else zeros written; `dst` ends no sooner than it. 0, or the errno that stopped it.
int zero_keeping_holes(int dst, uint64_t out, uint64_t len);
// [in, in + len) of `src` copied to `out` of `dst`: its data by copy_file_range (through the thread where that fails),
// its holes as zero_keeping_holes makes them. 0, or the errno that stopped it (EIO when `src` ends before `in + len`).
int copy_keeping_holes(int src, uint64_t in, int dst, uint64_t out, uint64_t len);

}   // namespace socketley::storage
