#pragma once
// What a log's start reads besides its segments, in Kafka's own formats where Kafka has one:
// - checkpoints in Kafka's text form: a version line, a count line, then one entry a line;
// - the leader epoch cache (`leader-epoch-checkpoint`): each epoch and the first offset written under it, which
//   OffsetForLeaderEpoch answers from and a follower truncates by;
// - the recovery point (`recovery-point-offset-checkpoint`, one entry): below it every byte was on the disk at the
//   last sync, so after an unclean stop only the segments from it on are read in full;
// - the clean mark (`.clean`), left by a clean stop and taken away by the next start;
// - producer snapshots (`<offset>.snapshot`): an owner's opaque producer state as of an offset, written at a roll,
//   so a start replays only the batches after it.
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace socketley::seglog
{

// Kafka's checkpoint text: "0\n<n>\n" and n lines of `fields` numbers separated by one space.
std::string checkpoint_text(const std::vector<std::vector<int64_t>>& entries);
// False for another version, a count that disagrees, or a line of another width.
bool parse_checkpoint(const std::string& text, size_t fields, std::vector<std::vector<int64_t>>& out);
// Written to `path` by a temporary name and a rename, synced: false when it could not be.
bool write_file_atomic(const std::string& path, const std::string& text, bool sync);

class leader_epoch_cache
{
public:
    // A batch of `epoch` at `offset`: an epoch above the last starts there; false when nothing changed.
    bool assign(int32_t epoch, int64_t offset);
    // The epoch after `epoch`'s start, or `log_end` for the newest: OffsetForLeaderEpoch's end offset, with the epoch
    // it belongs to (the largest at most `epoch`), or {-1, -1} when `epoch` is below every one kept.
    std::pair<int32_t, int64_t> end_offset_for(int32_t epoch, int64_t log_end) const;
    // Entries whose start is at or past `offset` let go (a log cut back).
    void truncate_from_end(int64_t offset);
    // Entries wholly below the log's start let go, the one it falls in moved to it.
    void truncate_from_start(int64_t offset);
    int32_t latest() const { return m_entries.empty() ? -1 : m_entries.back().first; }
    const std::vector<std::pair<int32_t, int64_t>>& entries() const { return m_entries; }

    std::string text() const;
    bool load(const std::string& text);

private:
    std::vector<std::pair<int32_t, int64_t>> m_entries;
};

// `<dir>/<offset, 20 digits>.snapshot`: the newest at most `at_most`, false when there is none.
bool latest_snapshot(const std::string& dir, int64_t at_most, int64_t& offset, std::string& blob);
bool write_snapshot(const std::string& dir, int64_t offset, const std::string& blob);
// Snapshots past `offset` (a cut log) and all but the newest `keep` let go.
void prune_snapshots(const std::string& dir, int64_t above, size_t keep);

}   // namespace socketley::seglog
