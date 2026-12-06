#pragma once
// The published states of a database and the pages older ones still hold (plan sqldb_P61 8.3a, 8.4): each applied
// bundle publishes a new root as a new version; a reader pins the version it reads; a page a version replaced is
// freed once no pinned version is older than that one and the last durable checkpoint no longer reaches it.  The
// pages so held are the version store; past the bound the oldest snapshot is ended (72000).
#include <cstdint>
#include <deque>
#include <map>
#include <vector>

#include "db_pages.h"
#include "db_store.h"

namespace socketley::sql::db
{

class versions
{
public:
    // The state the database starts from (the checkpoint's, after recovery's bundles), version 1.
    explicit versions(root start);

    const root& current() const { return m_current; }
    uint64_t current_version() const { return m_version; }

    // A new state; `replaced` are the pages the bundle took out of the tree (they stay readable for older versions),
    // `young` those of them made after every checkpoint begun so far, which no checkpoint reaches: free once no older
    // version is pinned, never written.
    uint64_t publish(root r, std::vector<page_no> replaced, std::vector<page_no> young = {});

    // A reader of the current state; unpin with the version pin() answered.
    uint64_t pin();
    // A reader of `version`, an older state another shard read (its commit_ts `ts`): false once a page it reaches went.
    bool pin_at(uint64_t version, uint64_t ts);
    void unpin(uint64_t version);

    // The checkpoint of `version` is durable: pages replaced at or before it are no longer on the disk's path.
    void checkpointed(uint64_t version);

    // Pages free to reuse now, appended to `out`.
    // `remote` is the oldest version other shards read (0: none), which holds pages as a pin here does.
    void collect(std::vector<page_no>& out, uint64_t remote = 0);
    // Pages still held that versions up to `version` replaced: not on the disk's path of a checkpoint at `version`.
    void held_upto(uint64_t version, std::vector<page_no>& out) const;

    // Pages held for pinned versions or the checkpoint, and the oldest pinned version's commit_ts (0 when none).
    uint64_t retained_pages() const { return m_retained; }
    // Of those, the pages open snapshots alone keep (the checkpoint has passed them): what ending a snapshot frees.
    uint64_t snapshot_pages() const;
    uint64_t oldest_pinned_ts() const;
    uint64_t oldest_pinned_version() const;
    size_t pins() const { return m_pin_count; }
    // The readers of the versions that carry the oldest pinned commit_ts.
    size_t oldest_pins() const;

private:
    struct batch
    {
        uint64_t version;              // the version that replaced them
        std::vector<page_no> pages;
    };
    root m_current;
    uint64_t m_version{1};
    uint64_t m_durable{0};             // the last version whose checkpoint is durable
    std::map<uint64_t, uint32_t> m_pinned;   // version -> readers
    std::map<uint64_t, uint64_t> m_ts;       // version -> its commit_ts, while pinned
    size_t m_pin_count{0};
    std::deque<batch> m_held, m_young;
    uint64_t m_freed_upto{0};          // the newest version whose replaced pages were freed: older ones are incomplete
    uint64_t m_retained{0};
};

}   // namespace socketley::sql::db
