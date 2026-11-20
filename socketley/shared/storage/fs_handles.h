#pragma once
// The opens a file protocol holds on each key and the share modes between them (MS-FSA 2.1.5.1.2): a second open is
// refused when it would do what a first does not share, or a first does what the second would not share. One table
// per storage decides (shard 0's); every shard's opens are entered in it by id, and a shard that starts drops
// whatever it held before.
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
    void release(uint64_t id);
    // The open `id` now names `key`, a rename it made.
    void rename(uint64_t id, std::string_view key);
    // Every open of the shard `shard` (the top 16 bits of an id) from a start before its `epoch` (the next 16), which
    // a shard that started again no longer holds; its opens since are kept, whenever this arrives.
    void drop_shard(uint32_t shard, uint32_t epoch);

    size_t size() const { return m_keys.size(); }
    std::vector<open_entry> opens_of(std::string_view key) const;

private:
    std::unordered_map<std::string, std::vector<open_entry>> m_opens;
    std::unordered_map<uint64_t, std::string> m_keys;
};

}   // namespace socketley::fs
