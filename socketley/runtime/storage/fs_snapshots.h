#pragma once
// A share's snapshots (share_P76 6.5): named moments, `socketley <storage> snapshot <share> <name>`, kept in
// <dir>/.fs/snapshots as lines "share TAB name TAB ms TAB bucket TAB prefix". A version that was a key's latest at
// a snapshot of a share it lies under is kept by a bucket's lifecycle, whatever its rules say, so "the state before
// the update" stays to be restored; and Previous Versions lists each snapshot's moment beside the others.
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace socketley::storage
{

struct share_snapshot
{
    std::string share;
    std::string name;
    int64_t     at_ms{0};
    // The bucket and folder the share stood for when the snapshot was made.
    std::string bucket;
    std::string prefix;
};

// The file's text read and written; false with `why` naming the line that is wrong.
bool parse_snapshots(std::string_view text, std::vector<share_snapshot>& out, std::string& why);
std::string format_snapshots(const std::vector<share_snapshot>& all);

// Whether a name may be a snapshot's: 1 to 64 of letters, digits, '.', '_', '-'.
bool valid_snapshot_name(std::string_view name);

// Whether a version of `key` in `bucket` that was its latest from `from_ms` until `until_ms` (when the next was made)
// is a snapshot's: one of a share it lies under was made in [from_ms, until_ms).
bool snapshot_keeps(const std::vector<share_snapshot>& all, std::string_view bucket, std::string_view key,
                    int64_t from_ms, int64_t until_ms);

}   // namespace socketley::storage
