#pragma once
// The opens a file protocol holds on each key, the share modes between them (MS-FSA 2.1.5.1.2) and their byte-range
// locks (MS-FSA 2.1.5.7) and leases (MS-SMB2 3.3.5.9.8, MS-FSA 2.1.4.12): a second open is refused when it would do
// what a first does not share, or a first does what the second would not share, a range is refused when another
// open's lock covers it, and a lease another client caches the file with is broken before what it would hide is
// done. One table per storage decides (shard 0's); every shard's opens are entered in it by id, and a shard that
// starts drops whatever it held before.
#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "fs_types.h"
#include "../util/transparent_string.h"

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

// What a lease lets a client cache, as SMB2_LEASE_* has it; an oplock is one of these too (level II R, exclusive RW,
// batch RWH).
inline constexpr uint32_t cache_read = 1, cache_handle = 2, cache_write = 4;
// How long a break waits for its acknowledgment before it is taken as given (MS-SMB2 3.3.2.5, 35 s).
inline constexpr int64_t break_wait_ms = 35'000;

// A lease asked for with an open: whose (a client's GUID and its key, empty for none) and what it would cache.
struct lease_req
{
    std::string key;
    uint32_t    want{0};
    // The client's epoch (SMB's v2 leases), which a new lease starts one past.
    uint16_t    epoch{0};
    // An oplock, whose levels are none, read, read-write and read-write-handle: a break takes handles with writes.
    bool        level_only{false};
};
// A lease as every shard knows it: whose, and what it caches now.
struct lease_entry
{
    std::string key;
    uint32_t    state{0};
    bool        level_only{false};
    bool operator==(const lease_entry&) const = default;
};
// A break the holder's shard is to tell the client of, through the open `open` that holds the lease.
// Why a lease or oplock is broken and which protocol's request did it (share_P76 8.7,
// socketley_storage_share_lease_breaks_total{cause, proto}): set by shard 0 where the table is asked, carried to the
// shard that tells the client.
enum class break_cause : uint8_t { open = 0, write = 1, rename = 2, remove = 3, setinfo = 4 };
enum class break_proto : uint8_t { other = 0, smb = 1, nfs = 2, sftp = 3, ftp = 4, s3 = 5, webdav = 6, cluster = 7 };
inline constexpr uint8_t break_causes = 5, break_protos = 8;
inline constexpr std::string_view break_cause_names[break_causes] = {"open", "write", "rename", "delete", "setinfo"};
inline constexpr std::string_view break_proto_names[break_protos] = {"other", "smb", "nfs", "sftp", "ftp", "s3",
                                                                     "webdav", "cluster"};
// The protocol a drive's fs::who names ("smb", "nfs", "sftp", "ftp", "webdav"), `other` for any else.
inline break_proto break_proto_of(std::string_view protocol)
{
    for (uint8_t i = 1; i < break_protos; ++i)
        if (protocol == break_proto_names[i])
            return static_cast<break_proto>(i);
    return break_proto::other;
}

struct lease_break
{
    uint64_t    open{0};
    std::string key;
    uint32_t    from{0};
    uint32_t    to{0};
    uint16_t    epoch{0};
    bool        ack{false};
    // Not a break: the open is closed by the server, an open of its application instance by another client having
    // taken its place (MS-SMB2 3.3.5.9.13), and is no longer in the table.
    bool        forced{false};
    // Why, and by which protocol's request (set where the table was asked; last, for the initializers that name the
    // fields before them by place).
    break_cause cause{break_cause::open};
    break_proto proto{break_proto::other};
};

// What an open asks of the table beside its share modes, and what it is given.
struct open_ask
{
    uint32_t  uses{0};
    uint32_t  shares{0};
    lease_req lease;
    // It replaces the file's bytes (an overwrite or a supersede), which ends every other client's read cache.
    bool      overwrite{false};
    // A directory, which no lease is granted on.
    bool      directory{false};
    // It may wait for its breaks to be acknowledged; one that may not is admitted while they go on.
    bool      may_wait{true};
    // Not a stat open though it reads, writes and deletes nothing: SMB's access beyond FILE_READ_ATTRIBUTES,
    // FILE_WRITE_ATTRIBUTES, READ_CONTROL and SYNCHRONIZE (FILE_READ_EA, WRITE_DAC, ...), which breaks what other
    // clients cache as any open does (MS-FSA 2.1.5.1.2; smbtorture smb2.lease.statopen4).
    bool      not_stat{false};
    // The same for an oplock, whose stat opens are fewer: READ_CONTROL breaks one (smbtorture smb2.oplock.statopen1).
    bool      not_stat_oplock{false};
    // Asked again after it waited for a break: it waits while another lease of the file is still being broken, the
    // breaks after the first among them (smbtorture smb2.lease.breaking3).
    bool      waited{false};
    // It is to remove the file at its close (SMB's FILE_DELETE_ON_CLOSE): the handles other clients cache are broken
    // first, as Windows and Samba do (smbtorture smb2.lease.unlink), so none holds an open the removal waits for.
    bool      delete_on_close{false};
    // The application instance it is made under (SMB2_CREATE_APP_INSTANCE_ID, 16 bytes; empty for none), its version
    // where one is given, and the client making it (its ClientGuid): an open of the same key and instance by another
    // client is closed for it, every shard's alike, or this one refused when that one's version is not older.
    std::string app;
    bool        app_versioned{false};
    uint64_t    app_high{0}, app_low{0};
    std::string client;
    // A named stream of the file (SMB's `file:name`), empty for the file: an entry of its own in the table, keyed
    // `<key>\0\0<stream>` (two '\0', which no bucket or key has), with share modes and a lease of its own beside the
    // file's (smbtorture smb2.lease.request, smb2.oplock.stream1) and no object behind it, its bytes being the
    // protocol's.
    std::string stream;
    // The open found no file of the name and makes it (new_name); a CREATE that must make it (only_new). Two that
    // both found it free are told apart here, where every open is entered in turn: the second is refused `exists`
    // (only_new) or told the file existed (open_got::existed) -- smbtorture smb2.create.multi, smb2.create.mkdir-dup.
    bool new_name{false};
    bool only_new{false};
    // The protocol that asks, for the breaks it makes (lease_break::proto).
    break_proto proto{break_proto::other};
};
// The table's key of `key`'s open as `ask` names it: the file's, or one of its named streams'.
inline std::string table_key(std::string key, const open_ask& ask)
{
    if (!ask.stream.empty())
    {
        key.append(2, '\0');
        key += ask.stream;
    }
    return key;
}
struct open_got
{
    uint32_t lease_state{0};
    uint16_t epoch{0};
    bool     breaking{false};
    // The opens of the key on other shards that may write, whose writes are to be committed before the open is
    // answered, so it reads them (a shard's own opens share one staging).
    std::vector<uint64_t> flush;
    // There were some, as the answer to another shard says.
    bool     flushed{false};
    // The file's size and time as the open found it, once those writes were committed (`sized`): the time every
    // protocol shows, the one a client set (x-amz-meta-mtime) or the bytes' own, and the ns past its ms.
    bool     sized{false};
    uint64_t size{0};
    int64_t  mtime_ms{0};
    uint32_t mtime_sub_ns{0};
    // An open of a new name (open_ask::new_name) that found the name another open had made before it.
    bool     existed{false};
};

// A key's locks and leases as shard 0 tells every shard of them, and read back; false for bytes that are no such
// message.
std::string encode_state(std::string_view key, const std::vector<range_lock>& held, const std::vector<lease_entry>& leases);
bool decode_state(std::string_view in, std::string& key, std::vector<range_lock>& held, std::vector<lease_entry>& leases);
// Whether a write through an open of lease `mine` must have another client's read or write cache broken.
bool breaks_on_write(const std::vector<lease_entry>& leases, std::string_view mine);

struct open_entry
{
    uint64_t id{0};
    uint32_t uses{0};
    uint32_t shares{0};
    // The lease it holds, empty for none.
    std::string lease;
    // Its application instance, version and client (open_ask).
    std::string app;
    bool        app_versioned{false};
    uint64_t    app_high{0}, app_low{0};
    std::string client;
};

// Whether a directory lease is the one a change's ParentLeaseKey names, which the change leaves unbroken. A lease is
// named by its client's GUID and its key, 16 bytes each; the ParentLeaseKey is matched by the key alone, whichever
// client holds the folder's lease, as Windows matches it (smbtorture smb2.dirlease.seteof and its kin: a second
// client naming the first's lease as its parent breaks it no more than the first does).
inline bool parent_lease_spares(std::string_view lease, std::string_view spared)
{
    if (spared.empty())
        return false;
    if (lease.size() == 32 && spared.size() == 32)
        return lease.substr(16) == spared.substr(16);
    return lease == spared;
}

class handle_table
{
public:
    // Whether an open of `key` with `uses` and `shares` may be had beside the opens there are, entered as `id` when it
    // may (fs_err::sharing when it may not), leases left as they are. An open that reads, writes and deletes nothing is
    // no party to share modes, either way.
    fs_err admit(std::string_view key, uint64_t id, uint32_t uses, uint32_t shares);
    // The same, with a lease asked for and the leases of other clients broken first: fs_err::breaking while a break
    // that must be acknowledged is under way (the open is not entered, and asks again), `breaks` what to tell.
    fs_err admit(std::string_view key, uint64_t id, const open_ask& ask, int64_t now_ms, open_got& got,
                 std::vector<lease_break>& breaks);
    // The client acknowledged a break of its lease `lease`, held by open `id`, caching `state` now; stale for a lease
    // not being broken, not_supported for a state the break did not leave it. A change that came during the break and
    // wants the lease lower breaks it on: `breaks` what to tell.
    fs_err ack(uint64_t id, std::string_view lease, uint32_t state, std::string& key, int64_t now_ms,
               std::vector<lease_break>& breaks);
    // A write, a size change, a byte-range lock or a removal of `key` through lease `mine` (empty for none, or
    // another protocol): every other lease and a level II oplock, its own too, is broken to none, nothing waiting
    // for an acknowledgment.
    std::vector<lease_break> written(std::string_view key, std::string_view mine, int64_t now_ms);
    // A name under the folder `folder` (its key, ending in '/' or the bucket's root) made, removed, renamed or
    // written: every directory lease of it that caches reads is broken to what it holds of handles (MS-SMB2 3.3.4.7,
    // directory leasing).
    std::vector<lease_break> child_changed(std::string_view folder, int64_t now_ms, std::string_view spared = {});
    // The breaks no client acknowledged within break_wait_ms, taken as given; the keys they were of.
    std::vector<std::string> expire(int64_t now_ms);
    // A folder `prefix` (its key with the slash) is to be renamed: fs_err::access while any file under it is open,
    // breaking none of their leases (MS-FSA 2.1.5.15.12); a client closes what it keeps open and asks again.
    fs_err rename_under(std::string_view prefix) const;
    // A folder's rename of every key under `from` (a key with the slash) to under `to`, begun once nothing under `from`
    // is open (rename_under) and no rename in flight touches either: until end_tree_move, an open of a key under
    // either is a sharing violation, so no client sees the folder half moved (share_P76 13, fs_move). busy while
    // another rename holds one of them.
    fs_err begin_tree_move(std::string_view from, std::string_view to);
    // The same, and while a file under `from` is open, the handles its leases cache are broken first: fs_err::breaking
    // while that is acknowledged (asked again then: refused while a file is still open, begun once none is), as
    // Windows breaks them for a folder's rename (smbtorture smb2.lease.rename_dir_openfile).
    fs_err begin_tree_move(std::string_view from, std::string_view to, int64_t now_ms, std::vector<lease_break>& breaks,
                           std::vector<std::string>& broken_keys);
    void   end_tree_move(std::string_view from, std::string_view to);
    // Whether `key` lies under a folder being renamed.
    bool   moving(std::string_view key) const;
    // The file `key` is to be renamed through an open of lease `mine`: every other lease of it caching handles gives
    // them up first (MS-FSA 2.1.5.15.12, 2.1.4.12's SET_INFORMATION; a batch oplock to none), never the renamer's
    // own (MS-FSA 2.1.4.12.2), fs_err::breaking while that is acknowledged.
    fs_err renaming(std::string_view key, std::string_view mine, int64_t now_ms, std::vector<lease_break>& breaks,
                    std::string_view onto = {});
    // The file open as `id` is delete-pending (on) or no longer (off): until its last open closes, no new open of it is
    // admitted (fs_err::delete_pending); stale for an id not open.
    fs_err set_delete_pending(uint64_t id, bool on);
    // The same, and set on, the handles other clients' leases of the file cache are broken (RH -> R), told in
    // `breaks` and not waited for, as Windows breaks them (smbtorture smb2.lease.unlink); `key` the file's.
    fs_err set_delete_pending(uint64_t id, bool on, int64_t now_ms, std::vector<lease_break>& breaks, std::string& key);
    // Each of these gives back the keys whose locks it changed, which every shard is then told.
    std::vector<std::string> release(uint64_t id);
    // release(), and whether that was the last open of a delete-pending file or of one of its named streams, which
    // the closer then removes -- the file, a stream's closer too (the file is no longer pending in the table either
    // way it ends); with `remove_stream`, whether a stream's handle was the last open of that stream set to be
    // removed, which its closer removes as well.
    std::vector<std::string> release(uint64_t id, bool& remove_now, bool* remove_stream = nullptr);
    // The open `id` now names `key`, a rename it made, and its locks go with it.
    std::vector<std::string> rename(uint64_t id, std::string_view key);
    // Every open of the shard `shard` (the top 16 bits of an id) from a start before its `epoch` (the next 16), which
    // a shard that started again no longer holds; its opens since are kept, whenever this arrives.
    std::vector<std::string> drop_shard(uint32_t shard, uint32_t epoch);

    // Every range of `want` locked for open `id`, or none of them (lock_conflict); stale for an id not open. An
    // exclusive lock is refused over any other, a shared one over another open's exclusive one.
    fs_err lock(uint64_t id, const std::vector<range_req>& want, std::string& key);
    // The byte-range locks one key holds at most, which every read and write through it is checked against
    // (share_P76 9.3): one more is busy.
    static constexpr size_t max_locks_per_key = 4096;
    // Each of `ranges` given up in order, as it was locked by `id`; not_locked at the first that is not, the ones
    // before it given up.
    fs_err unlock(uint64_t id, const std::vector<range_req>& ranges, std::string& key);
    // `give_up` (each as `id` locked it) given up and `take` locked in their place, at once or not at all: a POSIX
    // lock owner's ranges changed (NFS: a part unlocked, a lock over its own), which no other lock can be taken
    // between. not_locked where one of `give_up` is not held, lock_conflict where `take` meets another lock, the
    // ranges then as they were.
    fs_err relock(uint64_t id, const std::vector<range_req>& give_up, const std::vector<range_req>& take,
                  std::string& key);

    // Whether handle caching (H, a batch oplock) is granted; off, the most granted is RW (MS-SMB2 lets a server grant
    // less than asked), which a test of what H changes compares against.
    void grant_handles(bool on) { m_grant_handles = on; }

    size_t size() const { return m_keys.size(); }
    // The byte-range locks held, every key's.
    size_t range_count() const
    {
        size_t n = 0;
        for (const auto& [key, held] : m_ranges)
            n += held.size();
        return n;
    }
    std::vector<open_entry> opens_of(std::string_view key) const;
    const std::vector<range_lock>& ranges_of(std::string_view key) const;
    std::vector<lease_entry> leases_of(std::string_view key) const;
    // The same written over the front of `out`, never shrunk so its strings keep their room, and how many there are.
    size_t leases_into(std::string_view key, std::vector<lease_entry>& out) const;
    // Whether the leases of `key` are the first `n` of `v`, compared where they lie.
    bool leases_are(std::string_view key, const std::vector<lease_entry>& v, size_t n) const;
    // Every key that has locks or leases, for a shard that starts and must hear all of them.
    std::vector<std::string> locked_keys() const;

private:
    // The ranges of `id` taken out of its key's, with the key when there were any.
    bool drop_ranges(uint64_t id, const std::string& key);

    std::unordered_map<std::string, std::vector<open_entry>> m_opens;
    std::unordered_map<uint64_t, std::string> m_keys;
    std::unordered_map<std::string, std::vector<range_lock>, string_hash, string_equal> m_ranges;
    struct lease
    {
        std::string key;
        uint32_t    state{0};
        uint16_t    epoch{0};
        bool        level_only{false};
        bool        breaking{false};
        uint32_t    breaking_to{0};
        int64_t     deadline_ms{0};
        // An open that holds it, through which a break is told.
        uint64_t    holder{0};
        // What an open that came while it was being broken needs of it beyond breaking_to: broken to once the
        // acknowledgment comes (handles and writes; reads by that open itself after).
        bool        has_required{false};
        uint32_t    required{0};
        // What a change during the break asks it lower than it was told (a WRITE, a name made in its folder), ~0 for
        // nothing: the acknowledgment is of the state told, and the lease is broken on to this once it comes
        // (MS-SMB2 3.3.4.7: a break is not told twice at once).
        uint32_t    then_to{~0u};
    };
    // A break of `l` to `to`: told, and waited for when it takes caching of writes or handles away.
    // `next` a break that goes on from the last one (what an open needed that came during it), in the same epoch.
    void break_to(lease& l, uint32_t to, int64_t now_ms, std::vector<lease_break>& breaks, bool next = false);
    // The lease `lease` of `key` given up by open `id`, gone with its last holder.
    bool let_go_lease(const std::string& key, std::string_view lease, uint64_t id);
    std::unordered_map<std::string, std::vector<lease>, string_hash, string_equal> m_leases;
    bool m_grant_handles{true};
    // The files to be removed once their last open closes.
    std::unordered_set<std::string> m_delete_pending;
    // The folders being renamed, each its old and its new prefix.
    std::vector<std::pair<std::string, std::string>> m_tree_moves;
    // The file each lease key is held on, which no other file may be leased under (MS-SMB2 3.3.5.9.8).
    std::unordered_map<std::string, std::string> m_lease_files;
    // The named streams of a file that have opens (their keys of the table, `<file>\0\0<stream>`): an open of the file
    // that deletes is judged against theirs (smbtorture smb2.streams.delete).
    std::unordered_map<std::string, std::unordered_set<std::string>> m_streams_of;
};

}   // namespace socketley::fs
