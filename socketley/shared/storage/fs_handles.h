#pragma once
// The opens a file protocol holds on each key, the share modes between them (MS-FSA 2.1.5.1.2) and their byte-range
// locks (MS-FSA 2.1.5.7): a second open is refused when it would do what a first does not share, or a first does what
// the second would not share, and a range is refused when another open's lock covers it. One table per storage
// decides (shard 0's); every shard's opens are entered in it by id, and a shard that starts drops whatever it held
// before.
#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "fs_types.h"

namespace socketley::fs
{

// What an open does, and what it lets others do: the same three bits, as SMB's FILE_SHARE_* are.
inline constexpr uint32_t use_read = 1, use_write = 2, use_delete = 4, use_all = 7;

// The uses an SMB DesiredAccess asks for, `writable` saying what MAXIMUM_ALLOWED comes to.
uint32_t uses_of_access(uint32_t desired_access, bool writable);

// A byte-range lock an open holds, mandatory against every other open's reads and writes; one of no length at X
// meets a range holding bytes X - 1 and X, and {0, 0} meets nothing (MS-FSA 2.1.4.10).
struct range_lock
{
    uint64_t id{0};
    uint64_t off{0};
    uint64_t len{0};
    bool     exclusive{false};
    bool operator==(const range_lock&) const = default;
};
struct range_req
{
    uint64_t off{0};
    uint64_t len{0};
    bool     exclusive{false};
};

// Whether a read (or a write) of `len` bytes at `off` by open `id` meets one of `held`: a read another open's
// exclusive lock, a write any lock but the writer's own exclusive one (MS-FSA 2.1.4.10).
bool range_blocked(const std::vector<range_lock>& held, uint64_t id, uint64_t off, uint64_t len, bool write);

// A key's locks as shard 0 tells every shard of them, and read back; false for bytes that are no such message.
std::string encode_ranges(std::string_view key, const std::vector<range_lock>& held);
bool decode_ranges(std::string_view in, std::string& key, std::vector<range_lock>& held);

struct open_entry
{
    uint64_t id{0};
    uint32_t uses{0};
    uint32_t shares{0};
};

class handle_table
{
public:
    // Whether an open of `key` with `uses` and `shares` may be had beside the opens there are, entered as `id` when it
    // may (fs_err::sharing when it may not). An open that reads, writes and deletes nothing is no party to share
    // modes, either way.
    fs_err admit(std::string_view key, uint64_t id, uint32_t uses, uint32_t shares);
    // Each of these gives back the keys whose locks it changed, which every shard is then told.
    std::vector<std::string> release(uint64_t id);
    // The open `id` now names `key`, a rename it made, and its locks go with it.
    std::vector<std::string> rename(uint64_t id, std::string_view key);
    // Every open of the shard `shard` (the top 16 bits of an id) from a start before its `epoch` (the next 16), which
    // a shard that started again no longer holds; its opens since are kept, whenever this arrives.
    std::vector<std::string> drop_shard(uint32_t shard, uint32_t epoch);

    // Every range of `want` locked for open `id`, or none of them (lock_conflict); stale for an id not open. An
    // exclusive lock is refused over any other, a shared one over another open's exclusive one.
    fs_err lock(uint64_t id, const std::vector<range_req>& want, std::string& key);
    // Each of `ranges` given up in order, as it was locked by `id`; not_locked at the first that is not, the ones
    // before it given up.
    fs_err unlock(uint64_t id, const std::vector<range_req>& ranges, std::string& key);

    size_t size() const { return m_keys.size(); }
    std::vector<open_entry> opens_of(std::string_view key) const;
    const std::vector<range_lock>& ranges_of(std::string_view key) const;
    // Every key that has locks, for a shard that starts and must hear all of them.
    std::vector<std::string> locked_keys() const;

private:
    // The ranges of `id` taken out of its key's, with the key when there were any.
    bool drop_ranges(uint64_t id, const std::string& key);

    std::unordered_map<std::string, std::vector<open_entry>> m_opens;
    std::unordered_map<uint64_t, std::string> m_keys;
    std::unordered_map<std::string, std::vector<range_lock>> m_ranges;
};

}   // namespace socketley::fs
