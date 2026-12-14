#pragma once
// The buckets and objects of one storage runtime, on one directory.
//
// Everything after open() is asynchronous on the runtime's ring through
// file_io, so a slow disk shows up as latency on the requests waiting for it
// and never as a loop that stopped serving its other connections.
//
// ─── LAYOUT ─────────────────────────────────────────────────────────────────
//   <dir>/<bucket>/created            decimal milliseconds since the epoch, and on a second line the
//                                     id of the user that owns the bucket when it is not the default
//   <dir>/<bucket>/cors               the bucket's CORSConfiguration, when it has one, written by shard 0
//   <dir>/<bucket>/encryption         its ServerSideEncryptionConfiguration, likewise
//   <dir>/<bucket>/index.<shard>      the journal of puts and deletes
//   <dir>/<bucket>/tmp/<random>       a body on its way in; <owner>.apply-<random> a network drive's commit in
//                                     place, which a start applies again (drive_parts.h)
//   <dir>/<bucket>/parts/<hash>       the parts' digests of an object a network drive wrote
//   <dir>/<bucket>/streams/ab/<fid>.<h>  a file's named stream, extended attribute or dead property too large for its
//                                     header's slot: header (key "<fid>:<name>") + bytes, under the file's id (16 hex,
//                                     ab its first two) and the first 16 hex of sha256(name); a rename leaves them
//                                     (object_store_streams.cpp)
//   <dir>/<bucket>/lifecycle          its LifecycleConfiguration, likewise
//   <dir>/<bucket>/notification       its NotificationConfiguration, likewise
//   <dir>/<bucket>/object-lock        its ObjectLockConfiguration, likewise, which is never removed
//   <dir>/<bucket>/policy             its bucket policy, likewise
//   <dir>/<bucket>/replication        its ReplicationConfiguration, likewise
//   <dir>/<bucket>/versioning         its VersioningConfiguration, likewise
//   <dir>/<bucket>/versions/ab/<hash>.<id>
//                                     a noncurrent version of a key in a versioned bucket, made
//                                     with its 256 directories before the first configuration
//   <dir>/<bucket>/data/ab/<hash>     header + bytes, hash = sha256(key) in hex; the 256 ab
//                                     directories are made and synced with the bucket
//   <dir>/.trash/                     a deleted bucket, removed at the next start
//
// The object file is the truth and the journal is what makes a listing cheap:
// a start after a clean stop trusts the journal, and any other start reads
// every header and reconciles the journal against them.  So an answer waits for
// the file, its rename and its directory, and never for the journal, which is
// written behind it and synced in a group.
#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "checksum.h"
#include "compression.h"
#include "object_format.h"
#include "s3_acl.h"
#include "sse.h"
#include "../../shared/persist/group_sync.h"
#include "../../shared/persist/segment_log.h"
#include "../../shared/persist/sync_mode.h"
#include "../../shared/loop/event_loop.h"
#include "../../shared/loop/file_io.h"
#include "../../shared/ipc/cache_shard_map.h"
#include "../../shared/loop/hash_pool.h"
#include "../../shared/util/lru_index.h"
#include "../../shared/util/test_access.h"
#include "../../shared/util/transparent_string.h"

namespace socketley::storage
{

using persist::parse_sync_mode;
using persist::sync_mode;

struct cors_config;
struct lifecycle_config;
struct lock_config;
struct notify_config;
struct replication_config;
struct bucket_quota;
struct website_config;
struct public_access_block;
struct logging_config;
struct encryption_config;
class bucket_policy;

// The configuration documents a bucket keeps beside its objects, each in a file named for it.
enum class bucket_doc : uint8_t
{
    cors,
    lifecycle,
    policy,
    versioning,
    encryption,
    tagging,
    object_lock,
    notification,
    replication,
    quota,
    website,
    public_access,
    logging,
    ownership,
    acl,
};
// Every kind, for the walks that settle or take up all of a bucket's documents.
inline constexpr bucket_doc all_bucket_docs[] = {bucket_doc::cors,       bucket_doc::lifecycle, bucket_doc::policy,
                                                 bucket_doc::versioning, bucket_doc::encryption, bucket_doc::tagging,
                                                 bucket_doc::object_lock, bucket_doc::notification,
                                                 bucket_doc::replication, bucket_doc::quota, bucket_doc::website,
                                                 bucket_doc::public_access, bucket_doc::logging,
                                                 bucket_doc::ownership, bucket_doc::acl};

// A bucket's versioning: never configured, keeping every version, or writing the null version.
enum class versioning : uint8_t
{
    off,
    enabled,
    suspended,
};
// The most a document may be, so it crosses to a sibling shard in one message.
inline constexpr size_t doc_max_bytes = 4u << 20;

// What an operation came to, named for the S3 error a client is given.
enum class st : uint8_t
{
    ok,
    no_such_bucket,
    no_such_key,
    bucket_exists,
    bucket_not_empty,
    invalid_bucket_name,
    key_too_long,
    metadata_too_large,
    too_large,
    bad_digest,
    storage_full,
    // Another operation on the same bucket has to finish first.
    busy,
    // A create-only write found the key already there.
    precondition_failed,
    io_error,
    cancelled,
    // A version id the key has no version of.
    no_such_version,
    // The version asked for is a delete marker, which has no bytes or tags.
    delete_marker,
    // A shard that had to take part could not be reached, so nothing was changed.
    unavailable,
    // The version is under a retention or a legal hold that the request may not lift.
    locked,
    // The change does not fit the bucket's other configuration: object lock and versioning that is not Enabled.
    invalid_bucket_state,
    // The write would take the bucket, or the user who owns it, past its quota.
    quota_exceeded,
    // A new object's key is not well-formed UTF-8, which every listing would write out as it is.
    invalid_key_name,
    // The store cannot do it where the object lies (a rename in a versioned bucket, say), so the caller copies.
    not_supported,
};

const char* status_name(st s);

// What a failed disk call returns comes to: storage_full when the disk or its quota is, io_error otherwise.
inline st errno_status(int64_t res)
{
    return (res == -ENOSPC || res == -EDQUOT) ? st::storage_full : st::io_error;
}

// Same size, bytes and time: the version the index names, whatever wrote it.
// Where a key's record lies: its offset in the bucket's log and, once known under the log's current compaction count
// `gen`, its batch's segment (by base), position and length, which a read takes without asking the log.
struct seg_loc
{
    int64_t  off{0};
    int64_t  seg{-1};
    uint64_t pos{0};
    uint32_t len{0};
    uint32_t gen{0};
    seg_loc() = default;
    seg_loc(int64_t o) : off(o) {}   // NOLINT: an offset alone is a place not yet known
};

// Another shard's segment file, open: the descriptor is closed when the last read through it lets it go.
struct seg_file
{
    std::string path;
    uint32_t gen{0};
    uint64_t opened_ms{0};
    std::shared_ptr<const int> fd;
};

inline bool same_version(const object_meta& a, const object_meta& b)
{
    return a.size == b.size && a.mtime_ms == b.mtime_ms && a.md5 == b.md5 && a.parts == b.parts;
}

// Whether `key` may name a new object: st::ok, st::key_too_long for none or past max_key_bytes, or st::invalid_key_name.
st key_name_status(std::string_view key);

// The smallest string greater than every string that begins with `s`, empty
// when there is none because `s` is all 0xFF bytes.
inline std::string prefix_successor(std::string s)
{
    while (!s.empty() && static_cast<unsigned char>(s.back()) == 0xFF)
        s.pop_back();
    if (s.empty())
        return s;
    s.back() = static_cast<char>(static_cast<unsigned char>(s.back()) + 1);
    return s;
}

// A key's versions, newest first: a deque, since a new latest goes in at the front.
using version_list = std::deque<object_meta>;

struct bucket_info
{
    std::string name;
    int64_t     created_ms{0};
    // Empty for the default owner.
    std::string owner;
};

struct list_query
{
    std::string prefix;
    std::string delimiter;
    // Exclusive, S3's start-after and V1's marker.
    std::string start_after;
    // Inclusive, what a previous page said comes next; wins over start_after.
    std::string resume_at;
    bool        has_resume{false};
    size_t      max_keys{1000};
    // The files the drives are writing that have no object yet (object_store::begin_upload) listed too, as a drive's
    // folder shows them; never S3's, which has an object once its PUT is done.
    bool        with_uploads{false};
};

struct list_entry
{
    std::string key;
    object_meta meta;
};

struct list_page
{
    std::vector<list_entry>  objects;
    std::vector<std::string> prefixes;
    bool                     truncated{false};
    // Where the next page begins, meaningful when truncated.
    std::string              resume_at;
};

// What a walk of a listing reports, in key order, so a caller that renders each
// entry need not have it copied into a page first.
class list_visitor
{
public:
    virtual ~list_visitor() = default;
    virtual void object(const std::string& key, const object_meta& meta) = 0;
    virtual void prefix(std::string common) = 0;
    // The walk stopped with more behind it, which starts at `resume_at`.
    virtual void truncated(const std::string& resume_at) = 0;
};

struct put_result
{
    st          status{st::ok};
    object_meta meta;
};

// What a delete did: removed a version, or put a delete marker in front of the key.
struct remove_result
{
    st          status{st::ok};
    bool        existed{false};
    // The version removed, or the one made, is a delete marker.
    bool        marker{false};
    // The version removed or made, empty when the bucket keeps none.
    std::string version_id{};
};

// A query of ListObjectVersions.
struct version_query
{
    std::string prefix;
    std::string delimiter;
    // Exclusive: what a previous page returned last, a key alone or a key and one of its versions.
    std::string key_marker;
    std::string version_marker;
    size_t      max_keys{1000};
};

struct version_item
{
    // The key, or the common prefix when `prefix`.
    std::string key;
    object_meta meta;
    bool        latest{false};
    bool        prefix{false};
};

// A page of ListObjectVersions, in S3's order: key ascending, each key's versions newest first.
struct version_page
{
    std::vector<version_item> items;
    bool                      truncated{false};
};

struct open_result
{
    st          status{st::ok};
    int         fd{-1};
    object_meta meta;
    size_t      data_off{0};
    // Bytes of the body that arrived with the header read, so a small object
    // needs no second read.
    std::string prefetch;
    // The file is a delete marker, whose metadata `meta` holds and whose status is no_such_key.
    bool        delete_marker{false};
    // The file layer's fields of its header (8.2.1), which the index does not hold.
    decoded_header::fs_fields fs{};
};

// What has been stored, for `stats`.
struct store_totals
{
    uint64_t objects{0};
    uint64_t bytes{0};
    uint64_t buckets{0};
    uint64_t journal_records{0};
    uint64_t compactions{0};
    uint64_t fsyncs{0};
    // Group syncs (syncfs) for the changes answered before their syncs (sync_names), and changes so answered.
    uint64_t names_syncs{0};
    uint64_t names_unsynced{0};
    uint64_t puts{0};
    uint64_t deletes{0};
    // Tag changes written into their object's header, and those that needed the object written again.
    uint64_t tag_writes{0};
    uint64_t tag_rewrites{0};
    // Renames made without a copy.
    uint64_t moves{0};
    // Copies of an object's body (CopyObject, a WebDAV COPY or a MOVE that copies): cloned by the file system
    // (FICLONERANGE), copied in the kernel by ranges (copy_file_range), or read and written through the loop.
    uint64_t copies_cloned{0};
    uint64_t copies_ranged{0};
    uint64_t copies_pumped{0};
    // Object and version files whose headers the start read, zero when every journal was trusted.
    uint64_t start_files_read{0};
    // Empty files every bucket's pool holds ready for a small put, durable in pool/.
    uint64_t pool_ready{0};
    // Bodies committed as records of a segment log, the bytes its records hold that no key reads any longer, the
    // compactions that gave those back, and every compaction begun.
    uint64_t seg_puts{0};
    uint64_t seg_dead{0};
    uint64_t seg_compactions{0};
    uint64_t seg_compaction_runs{0};
    // Records written to files of their own because they were to be changed where they lie, or a start found them in
    // the logs of another shard count.
    uint64_t seg_moved_out{0};
};

struct recovery_report
{
    uint64_t buckets{0};
    uint64_t objects{0};
    uint64_t tmp_removed{0};
    // Journal records whose file was gone.
    uint64_t dropped{0};
    // Files whose journal record was missing or different.
    uint64_t adopted{0};
    uint64_t torn_tails{0};
    uint64_t rebuilt_journals{0};
    uint64_t corrupt_files{0};
    // Answered puts whose rename a crash took, moved into place from their pool file.
    uint64_t rolled_forward{0};
    // Records the segment logs held of the latest version of a key, and files a newer record stood in front of.
    uint64_t seg_records{0};
    uint64_t seg_files_dropped{0};
    // Commits in place a crash cut short, applied from their journals.
    uint64_t applied{0};
    // Noncurrent versions and delete markers read from the files, and copies a crash left of a version kept elsewhere.
    uint64_t versions{0};
    uint64_t version_duplicates{0};
    // Files whose headers were read.
    uint64_t files_read{0};
    bool     clean_start{false};
};

struct store_options
{
    std::string dir;
    uint32_t    shard{0};
    uint32_t    nshards{1};
    // Zero means no quota.
    uint64_t    max_bytes{0};
    // A body one request sends (a PUT, a part, a copy) and an object of parts, S3's two bounds; named so a test can
    // lower them.
    uint64_t    max_put_bytes{5ull << 30};
    uint64_t    max_object_bytes{5ull << 40};
    // The last changes a shard keeps for its listings' watchers (changes_after); one asked about before the oldest is
    // answered "list again". Named so a test can lower it.
    size_t      changes_kept{65536};
    // A journal is rewritten once it holds this many records more than the
    // live objects need, and no sooner than the floor below.
    uint64_t    compact_floor{4096};
    sync_mode   sync{sync_mode::always};
    uint32_t    sync_interval_ms{1000};
    // A body up to this many bytes is a record of its bucket's segment log (home_for); 0 keeps every body in a file of
    // its own. Named so a test can move it.
    uint64_t    seg_max{64u << 10};
};

// Where a body is kept: a file of its own under data/, or a record of its bucket's segment log under seg/.
enum class body_home : uint8_t
{
    own_file,
    segment,
};

// What home_for() decides a body's home by.
struct body_shape
{
    uint64_t size{0};
    // The size was promised before the first byte, as a Content-Length promises it.
    bool     known{false};
    // The body is changed where it lies after its commit: a drive's range write, an append.
    bool     changes{false};
    // The write makes a version that another write may make noncurrent.
    bool     versioned{false};
    // Encrypted as it is staged.
    bool     sealed{false};
    // A part of an upload, or a body placed into another object's file.
    bool     part{false};
};

// How long a stop lets the store's writes finish before it gives up on a clean marker, inside the daemon's two-second startup bound together with the wait below.
inline constexpr std::chrono::milliseconds stop_drain_bound{1000};
// How long a stop answers what its clients' connections still wait for before it closes them (storage_run::drain_answers):
// within the 3 s the daemon's stop waits for a worker, with the store's drain after it.
inline constexpr std::chrono::milliseconds stop_answer_bound{1500};
// How long an open waits, in all, for the processes before it on its shard or under another shard count to finish their stops.
inline constexpr std::chrono::milliseconds dir_lock_wait{1500};

class object_store;

// The preconditions of a conditional write, If-Match and If-None-Match as the request gave them.
struct put_condition
{
    std::string if_match;
    std::string if_none_match;

    bool any() const { return !if_match.empty() || !if_none_match.empty(); }
};

// What a delete asks of the version it removes, or of the latest it would put a delete marker in front of: an ETag
// list or *, its time in whole seconds, and its size; a version that is not there is removed by nobody, and no error.
struct delete_condition
{
    std::string if_match;
    int64_t     mtime_s{-1};
    int64_t     size{-1};

    bool any() const { return !if_match.empty() || mtime_s >= 0 || size >= 0; }
};

// ok, or precondition_failed when `current` is not what `c` asks for.
st check_delete_condition(const delete_condition& c, const object_meta& current);

// Whether a write under `c` may replace `current`, null for a key that is not there:
// ok, precondition_failed, or no_such_key for an If-Match with nothing to match.
st check_put_condition(const put_condition& c, const object_meta* current);

// Who asked for a change, as an event record names them: the user id or "anonymous", and the client's address.
struct change_origin
{
    std::string principal;
    std::string source_ip;
    // The change is a replica another runtime's replication made, which this one's replication does not send on.
    bool        replica{false};
    // The version id the replica's source gave it, which a delete marker it makes keeps when it can.
    std::string source_version{};
    // Another node of the cluster made the change, which no node sends on, and the stamp it made it with.
    bool        cluster{false};
    std::string stamp{};
    // The protocol the change came by, as the lease breaks it makes are counted (an fs::break_proto: 5 S3, 6 WebDAV,
    // 7 another node of the cluster; 0 for one that does not say).
    uint8_t     spoke{0};
    // A drive's commit of a file its client wrote, whose writes told shard 0 of the leases they break as they came.
    bool        drive{false};
    // A drive's rename of a file: the renamer's lease goes with it to the new name, and no other client's open is on
    // either (a rename over an open file is refused), so the leases of neither name are broken by its change. Not
    // `drive`, which a commit alone is: a rename is still refused over a file a retention holds.
    bool        drive_move{false};
    // The directory lease the change's own client holds on the key's folder, which the change does not break.
    std::string parent_lease{};
    // A delete marker a rename puts in front of the old name in a bucket that keeps versions: the key the file went
    // to (moved_to_extra).
    std::string moved_to{};
    // A drive client's change whose durability its own FLUSH asks for (SMB: a removal by delete-on-close, a rename):
    // answered before its syncs, which a group sync of the store (sync_names) makes within a second, or at the
    // client's FLUSH. A crash before leaves the file as it was or as it became, never between.
    bool        until_flush{false};
};

// A change of what a version keeps in its header's slots, made in place by the owner of its key.
struct header_change
{
    enum class kind : uint8_t { tags, retention, legal_hold, replication, acl, fs, meta, times };
    kind        what{kind::tags};
    // The tags in the encoding of tags_of(), the retention in retention_extra's (empty to remove it), ON or OFF, the
    // replication status a version's replication came to, the ACL in encode_acl()'s (empty for the default), or the
    // file layer's fields in encode_fs_part()'s, which replace the header's whole fs part (8.2.1: file id, attributes,
    // times, mode/uid/gid, link target, small streams), or a user metadata entry (x-amz-meta-<name>, a file's
    // extended attribute user.<name>): "<name>\0<value>" to set it, "<name>" alone to remove it; or a file's times
    // (times_change_value), the creation, access and change times into the fs part and the write time as
    // x-amz-meta-mtime, in one slot of the header, from the fs part the header has (a node of a cluster sends its
    // fs and meta changes on instead, which every version of it takes).
    std::string value;
    // The caller may shorten, remove or change a GOVERNANCE retention.
    bool        bypass{false};
    change_origin who{};
};

// A kind::times change's value: four i64 FILETIMEs, created, accessed, changed, written, a u8 of which are set
// (fs::time_created ..) and a u8 of the ns past the written one's 100. Read back also from a node of a cluster from
// before (32 bytes: the four in ns since 1970, 0 for one left as it is).
std::string times_change_value(const fs::time_set& t);
bool decode_times_change(std::string_view v, fs::time_set& t);

// What made a change, which decides the event a bucket's notification configuration is told of it as.
enum class change_cause : uint8_t
{
    put,
    post,
    copy,
    complete,
    remove,
    lifecycle,
    // A copy the scrub found corrupt taken away for another node's to replace, which nobody is told of.
    heal,
    // The old name of a renamed file removed once the new one is committed: told as a delete, and the file's streams,
    // which hang on its id, stay with it.
    renamed,
};

// A change to an object, told by the owner of its key to whoever sends its bucket's events and replicates it.
struct change_note
{
    std::string bucket;
    std::string key;
    change_origin who;
    // One notify_event bit.
    uint16_t    event{0};
    // The object's size and ETag, which a removal has none of.
    bool        has_object{false};
    uint64_t    size{0};
    std::string etag;
    std::string version_id;
    // The time the object or delete marker records, which tells it from another of the same bytes.
    int64_t     mtime_ms{0};
    // A new version's tags, in the encoding of tags_of(), and the replication status it was written with.
    std::string tags;
    std::string replication;
    // A version's retention (1), legal hold (2), file layer fields (3) or user metadata entry (4) changed rather than an
    // event, to the value of its extra entry (header_change::value).
    uint8_t     lock_change{0};
    std::string lock_value;
    // A delete marker's or a removal's stamp, which the other nodes of a cluster make it with.
    std::string stamp;
    // A removal of a key this node did not have, which only the other nodes of a cluster are told, since they may.
    bool        absent{false};
    // The old name of a renamed file, whose removal the rename's own change ('v' to a cluster) carries.
    bool        renamed_away{false};
    // A write that replaces an object the key had, and the key a rename's new name was the old one of.
    bool        existed{false};
    std::string renamed_from;
};

// Whoever sends a bucket's events and copies, told of each change by the owner of its key.
class change_sink
{
public:
    virtual ~change_sink() = default;
    // Writes the events of a change about to be made, held back until settle(); 0 when it sends none.
    virtual uint64_t stage(const change_note& n) = 0;
    // Runs `then` once what stage() wrote is durable.
    virtual void staged(uint64_t ticket, std::function<void()> then) = 0;
    // Whether the change was made, which sends or drops its events; `then` runs once that is durable.
    virtual void settle(uint64_t ticket, bool made, std::function<void()> then) = 0;
    // A change already made and durable, whose answer runs once its events are durable.
    virtual void made(change_note n, std::function<void()> answer) = 0;
    // Every change to an object as it is staged, whether or not the bucket sends events for it.
    virtual void touched(const change_note&) {}
};

// What the owner of a key needs to make a body a visible object.
struct commit_request
{
    std::string bucket;
    std::string key;
    // In the bucket's tmp directory, written and synced.
    std::string tmp_name;
    object_meta meta;
    // Decided by the owner under the key's lane, so two racing conditional writers cannot both win.
    put_condition cond;
    // A file from the bucket's pool, whose name was durable before the body
    // was written, so the answer waits for the rename and not for its sync.
    bool        pooled{false};
    change_cause cause{change_cause::put};
    change_origin who;
    // The body's descriptor when its sync is left to the owner's commit, which runs it beside the event's record.
    int         body_fd{-1};
    // A rename's: the bytes are an object already, counted in the quotas and stamped by whoever wrote them.
    bool        moved{false};
    // A commit in place (drive_parts.h): `tmp_name` is its synced apply journal, applied to the key's file only while
    // the key is still `base` in that file (`base_ino`, `base_dev`) and no other descriptor has it open; otherwise
    // the answer is not_supported, nothing was written, and the caller commits a whole file instead.
    bool        in_place{false};
    object_meta base;
    uint64_t    base_ino{0};
    uint64_t    base_dev{0};
    // A rename's (`moved`): the key the object had.
    std::string moved_from;
    // Made visible and not synced (fs::staging::commit_visible): the body and the rename are left to the commit that
    // follows, which syncs both.
    bool        relaxed{false};
    // A body whose home is the segment log (home_for): header and body as its file would hold them, carried to the
    // owner, which appends it to its log; `tmp_name` is then empty.
    std::string image;
};

// A body being written, from the first byte to the commit.
//
// The staged bytes are written in large pieces while the next ones arrive, the
// digest is taken as they go past, and nothing but the two staging buffers --
// and for a sealed body each one's sealed copy -- is ever held: a 5 GiB object
// needs no more memory than a 5 MiB one.
class put_op : public std::enable_shared_from_this<put_op>
{
public:
    ~put_op();

    // Where the next bytes go and how many fit, so a receive can land straight
    // in the staging buffer; staged() says how many did.  Zero room means a
    // write is in flight, and the ready callback says when it is not.
    char*  stage_ptr();
    size_t stage_room() const;
    void   staged(size_t n);

    // Copies in as many of `p` as fit and returns how many, for a caller whose
    // bytes are not in place already.
    size_t append(const char* p, size_t n);

    void on_ready(std::function<void()> cb) { m_ready_cb = std::move(cb); }

    // The commit is refused unless what the key holds then meets `c`.
    void set_condition(put_condition c)
    {
        m_cond = std::move(c);
        // A pooled file is rolled forward after a crash, which a condition would have refused.
        if (m_cond.any() && m_pooled)
            fail(st::io_error);
    }
    // The commit refuses to replace an object that is already there.
    void set_create_only(bool on) { set_condition(on ? put_condition{{}, "*"} : put_condition{}); }
    // Committed without syncing its body or its rename (commit_request::relaxed).
    void set_relaxed(bool on) { m_relaxed = on; }

    // Called once, with the reason, if the write fails before finish().
    void on_failed(std::function<void(st)> cb) { m_failed_cb = std::move(cb); }

    bool failed() const { return m_status != st::ok; }
    st   status() const { return m_status; }
    uint64_t received() const { return m_received; }

    // All the bytes are in.  An expected digest that does not match the body
    // fails the operation with bad_digest before anything is committed.
    void finish(const md5_t* expected_md5, std::function<void(put_result)> cb);

    // The body will not complete: the temporary file is removed.
    void abort();

    // Takes the checksum of the body as it is staged and checks it against
    // `expected_b64` (empty for none) when the body is complete.  The caller
    // has put an entry named checksum_header(algo) in the meta given to
    // begin_put, holding a value of the length the checksum has, so that the
    // header reserved room for it.
    void track_checksum(checksum_algo algo, std::string expected_b64);
    // The value a trailer carried after the body, which is checked at finish().
    void expect_checksum(std::string b64);
    // Takes the CRC64NVME of a part's body besides any checksum its client named, into part_crc_extra, an entry the
    // caller has put in the meta given to begin_put with a value of the right length.
    void track_part_crc();

    // Where a finished body goes instead of into the object namespace: a
    // multipart part, which the caller renames and keeps track of itself.
    using committer = std::function<void(commit_request, std::function<void(put_result)>)>;
    void set_committer(committer c)
    {
        m_committer = std::move(c);
        // A pooled file is rolled forward into the object namespace, which is not where this one goes.
        if (m_pooled)
            fail(st::io_error);
    }

    // The body goes to `path` at `off`, at most `room` bytes of it, and the temporary
    // file holds the header alone: a multipart part written where its object will read it.
    void place_body(std::string path, uint64_t off, uint64_t room);

    // The object's key and bucket, for the caller's log line.
    const std::string& key() const { return m_key; }

    // What the commit is told it is and who asked for it, for the event it may make.
    void set_cause(change_cause c) { m_cause = c; }
    void set_origin(change_origin who) { m_who = std::move(who); }

private:
    friend class object_store;
    put_op() = default;

    // `hashing` is a buffer whose write is done and whose digest is not, held
    // because a helper thread is still reading it.
    enum class stage_state : uint8_t { free, filling, full, writing, hashing };

    struct stage
    {
        // Shared with the digest jobs, which may outlive this operation.
        std::shared_ptr<char[]> data;
        // The sealed chunks of `data`, written instead of it when the body is encrypted.
        std::shared_ptr<char[]> out;
        size_t                  fill{0};
        // Where the bytes not yet handed to the digests begin.
        size_t                  hashed{0};
        uint64_t                file_off{0};
        stage_state             state{stage_state::free};
        // Digest jobs of this buffer that have not reported.
        uint32_t                hash_out{0};
    };

    // The digests of a body, which a helper thread updates while the operation
    // is waiting for it, and which the operation reads only after they are done.
    struct hash_state
    {
        md5_stream                       md5;
        std::unique_ptr<checksum_stream> ck;
        std::unique_ptr<checksum_stream> part_crc;
    };

    void on_hashed(int stage_index);
    // Hands what the active buffer holds past `hashed` to the digests; `last` is the end of the body.
    void hash_staged(bool last);
    void finish_now();
    void begin(object_store* store, std::string bucket, std::string key, object_meta meta,
               uint64_t expected, bool size_known, bool plain, const sse_seal_spec* seal, bool wide = false);
    void pump();
    void flush(stage& s);
    // The flags a body's write to `fd` goes out with: RWF_DONTCACHE for one of a MiB or more, which a reader seldom
    // asks for again soon and which would otherwise push out of the page cache what is read.
    int body_write_flags(int fd) const;
    // The bytes a buffer takes before it is written: an encrypted body's are whole chunks.
    size_t limit(const stage& s) const { return m_seal && s.file_off != 0 ? m_cap - m_header_len : m_cap; }
    // Seals an encrypted buffer's chunks, then writes them where the body's layout puts them.
    void flush_sealed(stage& s);
    void write_sealed(stage& s, size_t lead, size_t n, bool last);
    // Writes the empty chunk that ends a sealed body whose length is whole chunks and whose buffers are written.
    void write_sealed_tail();
    // Puts the digest of a pooled body's sealed bytes into its header, in front of them in the buffer.
    bool seal_pooled_header(stage& s, size_t lead, bool last, const md5_t& digest);
    void on_write_done(stage& s, int64_t res);
    void fail(st why);
    void maybe_finish();
    void synced(int64_t res);
    // Hands the written body to its commit, with its descriptor when the commit is to sync it.
    void commit_body(int body_fd);
    void cleanup_tmp();
    void release();

    object_store*         m_store{nullptr};
    std::shared_ptr<bool> m_alive;
    std::string           m_bucket;
    std::string           m_key;
    object_meta           m_meta;
    std::string           m_tmp_name;
    std::string           m_header;
    size_t                m_header_len{0};
    size_t                m_cap{0};
    stage                 m_stage[2];
    int                   m_active{0};
    int                   m_tmp_fd{-1};
    bool                  m_opening{true};
    bool                  m_pooled{false};
    bool                  m_released{false};
    // Bytes reserved against the quota until this operation ends.
    uint64_t              m_reserved{0};

    uint64_t   m_received{0};
    uint64_t   m_limit{0};
    // The body's length when it was promised, and never reached otherwise.
    uint64_t   m_whole{UINT64_MAX};
    // Where the next buffer to be filled begins in the file.
    uint64_t   m_next_off{0};
    std::shared_ptr<hash_state> m_hs;
    // Body pieces hashed on the pool's threads rather than here, when the body is big enough to be worth the hop.
    bool        m_async{false};
    uint32_t    m_lane{0};
    uint32_t    m_hash_out{0};
    bool        m_finish_wait{false};
    md5_t       m_expect_md5{};
    bool        m_has_expect_md5{false};
    std::string m_ck_expect;
    // The key the body is encrypted with, shared with the jobs that seal it, and their lane.
    std::shared_ptr<const sse_seal_spec> m_seal;
    uint32_t    m_seal_lane{0};
    // The chunk that ends the sealed stream has been written, and the one written on its own when no buffer held it.
    bool        m_tail_sealed{false};
    bool        m_tail_writing{false};
    std::array<char, sse_overhead> m_tail{};
    committer   m_committer;
    // A body put with no file id of its own (an S3 or WebDAV PUT): the file it overwrites keeps its id and generation,
    // which finish() takes from the object there then, the room for them reserved at begin().
    bool        m_carry_id{false};
    // What another shard, the key's owner, said is there (asked at begin()): known once it answered, which finish()
    // waits for.
    bool        m_there_known{false};
    bool        m_there{false};
    uint64_t    m_there_id{0};
    uint32_t    m_there_gen{0};
    change_cause m_cause{change_cause::put};
    change_origin m_who;
    st         m_status{st::ok};
    // A body placed into another file by place_body(), and the syncs still owed before the commit.
    bool        m_placed{false};
    // A body large enough (or of a size not known) to be written past the page cache.
    bool        m_cold{false};
    bool        m_placing{false};
    int         m_place_fd{-1};
    uint64_t    m_place_off{0};
    uint64_t    m_place_room{0};
    int         m_syncs_left{0};

    bool                             m_eof{false};
    bool                             m_first_written{false};
    bool                             m_header_done{false};
    bool                             m_header_writing{false};
    bool                             m_sync_started{false};
    bool                             m_tmp_committed{false};
    put_condition                    m_cond;
    bool                             m_relaxed{false};
    // A body whose home is the segment log: what its file would hold is built here and carried to the owner's log.
    bool                             m_seg{false};
    std::string                      m_image;
    void image_write(const char* p, size_t n, uint64_t off);
    mutable bool                     m_want_ready{false};
    std::function<void(put_result)>  m_done;
    std::function<void()>            m_ready_cb;
    std::function<void(st)>          m_failed_cb;
    bool                             m_notified_failed{false};
};

// The steps of a store that belong to another shard, handed to whatever carries a request to a sibling.
class shard_peers
{
public:
    virtual ~shard_peers() = default;
    virtual void commit(uint32_t owner, commit_request req, std::function<void(put_result)> cb) = 0;
    // `version_id` empty deletes the key as the bucket's versioning says, and otherwise that version of it.
    // `bypass` lets the removal of a version go past a GOVERNANCE retention.
    virtual void remove(uint32_t owner, std::string bucket, std::string key, std::string version_id, bool bypass,
                        change_origin who, std::function<void(remove_result)> cb, delete_condition cond = {}) = 0;
    virtual void change_header(uint32_t owner, std::string bucket, std::string key, std::string version_id,
                               header_change change, std::function<void(st, std::string version_id)> cb) = 0;
    // Tells every sibling that may hold the key to drop it, and `done` runs once each has answered or is gone.
    virtual void invalidate(std::string bucket, std::string key, std::function<void()> done) = 0;
    // Asks the owner whether `read` is the version it indexes, which also has it tell this shard when that changes.
    virtual void hold(uint32_t owner, std::string bucket, std::string key, const object_meta& read,
                      std::function<void(bool)> cb) = 0;
    // Renames the object `from`, which `owner` holds, to `to`; object_store::move says how.
    virtual void move(uint32_t owner, std::string bucket, std::string from, std::string to, bool replace,
                      change_origin who, std::function<void(st)> cb) = 0;
    // Where the owner keeps the key's record (object_store::locate); a transport with no siblings knows of none.
    // With `hold` the owner also holds this shard for the record it names, as `hold` would, and says so in `held`.
    virtual void locate(uint32_t, std::string, std::string, bool,
                        std::function<void(st, std::string path, uint64_t pos, uint32_t len, uint32_t gen, bool held)> cb)
    {
        cb(st::no_such_key, {}, 0, 0, 0, false);
    }
};

class object_store
{
public:
    object_store(event_loop& loop, file_io& io, store_options opts);
    ~object_store();

    object_store(const object_store&)            = delete;
    object_store& operator=(const object_store&) = delete;

    // Reads the directory, removes what a crash left and reconciles the
    // journals; blocking, and only ever called before the runtime serves.
    bool open(std::string& err, recovery_report* report = nullptr);

    // Marks the directory as cleanly stopped when nothing is in flight, so the
    // next start can trust its journals; blocking, called from teardown.
    void close(bool clean);

    // ── Buckets ─────────────────────────────────────────────────────────────
    bool has_bucket(std::string_view name) const;
    std::vector<bucket_info> buckets() const;
    // `owner` is the id of the user that made it, empty for the default owner; `created_ms`, when not 0, is the time
    // another node made it at.
    void create_bucket(std::string name, std::string owner, std::function<void(st)> cb, int64_t created_ms = 0);
    void delete_bucket(std::string name, std::function<void(st)> cb);
    // The id of the user that owns a bucket, empty for the default owner or a bucket that is not here.
    std::string_view bucket_owner(std::string_view name) const;

    // The halves of a bucket's life that a sharded runtime runs on more than
    // one shard: the others take up a bucket shard 0 made, and drop one in
    // three steps so that no shard is left holding a directory that moved.
    void adopt_bucket(std::string name, int64_t created_ms, std::string owner, std::function<void(st)> cb);
    int64_t bucket_created_ms(std::string_view name) const;
    // Refuses a bucket that holds objects or work, and otherwise stops it
    // taking any until it is dropped or the drop is aborted.
    st   drop_check(std::string_view name);
    void drop_abort(std::string_view name);
    // Runs `then` once no change of the bucket holds its key's lane for the record of its events' end, which an
    // answered change may still do and a drop must not mistake for work.
    void after_settled(std::string_view name, std::function<void()> then);
    void drop_rename(std::string name, std::function<void(st)> cb);
    void drop_forget(std::string_view name);
    // Whatever else is at work in a bucket that a drop must wait out, such as a
    // completion being assembled: true keeps the bucket.
    void set_drop_guard(std::function<bool(std::string_view bucket)> guard) { m_drop_guard = std::move(guard); }
    // Told the name of each bucket this shard lets go of, so what else it kept of the bucket goes too.
    void set_forget_listener(std::function<void(const std::string& bucket)> fn) { m_forget_listener = std::move(fn); }
    // Told each key whose latest version this shard put in place or took away, once its bucket's map says so.
    void set_key_listener(std::function<void(const std::string& bucket, const std::string& key)> fn)
    {
        m_key_listener = std::move(fn);
    }
    // The latest version of a key this shard owns, null where there is none; valid until the bucket next changes.
    const object_meta* latest_here(std::string_view bucket, std::string_view key) const;
    // Up to `n` of the keys this shard owns past `after` (from the first where `from_start`), in order, as fn(key,
    // latest); false once the bucket has none past the last.
    bool walk_here(std::string_view bucket, const std::string& after, bool from_start, size_t n,
                   const std::function<void(const std::string& key, const object_meta& m)>& fn) const;
    // Removes a body that will not become anything from the bucket's tmp directory.
    void remove_tmp(std::string_view bucket, std::string tmp_name);

    // ── Configuration documents: CORS, lifecycle and policy ─────────────────
    // Shard 0 changes a document in three steps, and the file `<kind>.new` exists exactly while a change is
    // undecided: staged writes it, committed makes it the document (an empty one removes it), abandoned removes it.
    void stage_doc(bucket_doc kind, std::string name, std::string xml, std::function<void(st)> cb);
    // `cb` hears whether the change is now the file every shard settles by, and how the syncs went.
    void commit_doc(bucket_doc kind, std::string name, std::string xml, std::function<void(bool visible, st)> cb);
    void abandon_doc(bucket_doc kind, std::string name, std::function<void()> cb);
    // Takes up a document another shard wrote.
    st adopt_doc(bucket_doc kind, std::string_view name, std::string_view xml);

    // A shard told that change `seq` may happen serves nothing of the bucket until it knows how it ended.
    st doubt_doc(bucket_doc kind, std::string_view name, uint64_t seq);
    // How change `seq` ended: `xml` is the document it made, or null when it was abandoned.
    void decided_doc(bucket_doc kind, std::string_view name, uint64_t seq, const std::string* xml);
    // Whether any bucket here is in doubt, so a request to a store with none looks nothing up.
    bool any_doubt() const { return m_doubt_buckets != 0; }
    // Settles a bucket in doubt from the files shard 0 decides by; false while a change to it is undecided.
    bool docs_settled(std::string_view name);
    void settle_all_docs();

    // Whether any bucket has CORS rules, so a request to a store without them looks nothing up.
    bool any_cors() const { return m_cors_buckets != 0; }
    // The bucket's CORS rules, null when it has none; valid until they next change.
    const cors_config* bucket_cors(std::string_view name) const;
    // The bucket's Tagging document, null when it has none.
    std::shared_ptr<const std::string> bucket_tagging(std::string_view name) const;
    // The bucket's object lock configuration, null when object lock was never enabled on it.
    std::shared_ptr<const lock_config> bucket_lock(std::string_view name) const;
    // Whether a document of `kind` may become `xml` beside the bucket's others, which shard 0 asks in the order of its changes.
    st doc_conflict(bucket_doc kind, std::string_view name, std::string_view xml) const;
    // The bucket's lifecycle rules, null when it has none.
    std::shared_ptr<const lifecycle_config> lifecycle(std::string_view name) const;
    // How many buckets have lifecycle rules.
    size_t lifecycle_buckets() const { return m_lifecycle_buckets; }
    // Whether any bucket has a policy, so a request to a store without one looks nothing up.
    bool any_policy() const { return m_policy_buckets != 0; }
    // Whether the bucket encrypts every new object it is given without being asked to.
    bool bucket_encrypts(std::string_view name) const;
    // How it encrypts them, null for a bucket that does not or whose document no longer parses.
    std::shared_ptr<const encryption_config> bucket_encryption(std::string_view name) const;
    // The bucket's policy, null when it has none; valid until it next changes.
    const bucket_policy* policy(std::string_view name) const;
    // Told whenever a bucket's lifecycle rules change here.
    void set_lifecycle_listener(std::function<void()> fn) { m_lifecycle_listener = std::move(fn); }
    // The bucket's notification configuration, null when it has none.
    std::shared_ptr<const notify_config> bucket_notify(std::string_view name) const;
    // Told by the owner of a key of each change to an object of a bucket with a notification or a replication
    // configuration.
    void set_change_sink(change_sink* sink) { m_sink = sink; }
    // Every bucket's changes go to the sink, for a node of a cluster, which sends each to the other nodes.
    void set_mirror(bool on) { m_mirror = on; }
    bool mirror() const { return m_mirror; }
    // Reads back the removals this shard noted in the last day, from <dir>/.removed.<shard>, and goes on noting them
    // there; blocking, so it runs at open.
    bool open_removed(std::string& err);
    // Every removal noted and still kept: the bucket, the key, the version id (empty for a key's), and when.
    void each_removed(const std::function<void(const std::string& bucket, const std::string& key, const std::string& id,
                                               int64_t when_ms)>& fn) const;
    // Whether the change `n` describes is in the files, for a start deciding a staged event; blocking.
    bool change_on_disk(const change_note& n) const;
    // The bucket's replication configuration, null when it has none.
    std::shared_ptr<const replication_config> bucket_replication(std::string_view name) const;
    // The bucket's quota, null when it has none.
    std::shared_ptr<const bucket_quota> bucket_quota_of(std::string_view name) const;
    // The bucket's website configuration, null when it has none.
    std::shared_ptr<const website_config> bucket_website(std::string_view name) const;
    // The bucket's public access block, null when it has none.
    std::shared_ptr<const public_access_block> bucket_public_access(std::string_view name) const;
    // Where the bucket's access log goes, null when it is not logged.
    std::shared_ptr<const logging_config> bucket_logging(std::string_view name) const;
    // The bucket's ownership controls, unset when it was given none, and its ACL, null for its owner's full control.
    object_ownership bucket_ownership(std::string_view name) const;
    std::shared_ptr<const acl_list> bucket_acl(std::string_view name) const;
    bool any_logging() const { return m_logging_buckets != 0; }
    // Whether a bucket takes ACLs, which every request then has its grants judged for.
    bool any_acls() const { return m_acl_buckets != 0; }
    // The quota on the bytes of every bucket user `owner` owns, 0 for none, asked of whoever knows the users.
    void set_owner_quota(std::function<uint64_t(std::string_view owner)> fn) { m_owner_quota = std::move(fn); }
    // Every version of `bucket` this shard indexes, the latest of each key and the others, delete markers included.
    void each_version(std::string_view bucket,
                      const std::function<void(const std::string& key, const object_meta& m)>& fn) const;
    // Up to `limit` keys of `bucket` this shard indexes after `after`, in order, each with every version it has, delete
    // markers included; the number handed to `fn`.
    size_t keys_after(std::string_view bucket, std::string_view after, size_t limit,
                      const std::function<void(const std::string& key, const std::vector<const object_meta*>& versions)>&
                          fn) const;
    // The text of every document bucket `name` has, as its files hold it; blocking, for a cluster's seeding of a node.
    std::vector<std::pair<bucket_doc, std::string>> bucket_docs_text(std::string_view name) const;

    // ── Sharding ────────────────────────────────────────────────────────────
    uint32_t shard() const { return m_opts.shard; }
    uint32_t shards() const { return m_opts.nshards; }
    uint32_t owner_of(std::string_view bucket, std::string_view key) const;
    bool     owns(std::string_view bucket, std::string_view key) const
    {
        return owner_of(bucket, key) == m_opts.shard;
    }
    void set_peers(shard_peers* peers) { m_peers = peers; }

    // ── Objects, answered from memory ───────────────────────────────────────
    // Holds only the keys this shard owns, and the pointer is valid until the next operation that changes the bucket.
    const object_meta* find(std::string_view bucket, std::string_view key) const;

    // ── Files being uploaded through a drive, with no object yet ────────────
    // A file a drive's client made (an SFTP open that creates it) is in this table of the shard whose staging holds
    // it from its open to its commit or its end: the drives' stat and listings (list_query::with_uploads) show it,
    // with the size it has, as an SFTP server shows a file it is writing; S3 does not, and nothing is written for it
    // -- a crash before the commit leaves no file, as sftp-server's unsynced empty one. In place of a commit of an
    // empty object at the open (its staging, rename, journal record and audit line for every file).
    void begin_upload(std::string_view bucket, const std::string& key, const object_meta& m);
    void update_upload(std::string_view bucket, std::string_view key, uint64_t size, int64_t mtime_ms);
    void end_upload(std::string_view bucket, std::string_view key);
    const object_meta* find_upload(std::string_view bucket, std::string_view key) const;

    // ── Hot small objects, kept in memory ───────────────────────────────────
    // The bytes of small objects, so a hot one is answered without opening its
    // file.  A key this shard owns is dropped wherever its index entry changes
    // and taken only while it still matches the index; another shard's key has
    // no index entry here, so its owner tells every sibling to drop it before
    // the commit or the delete is answered, and a read that a drop arrived
    // during is not kept.
    static constexpr uint64_t hot_max_object = 60000;
    // The bytes of `key` when they are held for exactly the version `current` names.
    const std::string* hot_get(std::string_view bucket, std::string_view key, const object_meta& current);
    // A held copy, found by one lookup, with the index's own record of its version when this shard owns the key.
    struct hot_hit
    {
        const object_meta* meta{nullptr};
        // Null when only the metadata of another shard's key is held, which is what a HEAD of it keeps.
        const std::string* body{nullptr};
        // The response headers of this version as text, empty until a reader renders them.
        std::string*       head{nullptr};
        // The copy is of another shard's key, so `meta` is what its read found and not an index record.
        bool               foreign{false};
    };
    bool hot_find(std::string_view bucket, std::string_view key, hot_hit& out);
    // Keeps what a read brought in, when `read` is still the indexed version.
    void hot_put(std::string_view bucket, std::string_view key, const object_meta& read, std::string_view body);
    uint64_t hot_bytes() const { return m_hot_bytes; }
    // Counts the headers just rendered into a held copy's `head` against the budget.
    void hot_charge(size_t n) { m_hot_bytes += n; }
    // Read before a read of another shard's key starts, and handed back to hot_put_foreign when it ends.
    uint64_t hot_epoch() const { return m_drop_epoch; }
    // Keeps what a read of another shard's key brought in once its owner has said it is current, unless a drop of
    // that key or of its bucket arrived since `epoch`; an empty `body` keeps the metadata alone, for an object of any size.
    void hot_put_foreign(std::string_view bucket, std::string_view key, uint64_t epoch, const object_meta& read,
                         std::string_view body);
    // The owner's word that the key changed: drops it and refuses the reads that were in flight.
    void hot_invalidate(std::string_view bucket, std::string_view key);
    // A sibling started, so every copy of its keys may be older than its files, and so may every read in flight.
    void hot_forget_owner(uint32_t shard);
    // A large plain object's file kept open for the next GET of the version `current` names: a copy of its
    // descriptor and where its body begins, or -1 when none is kept for that version.
    int kept_open(std::string_view bucket, std::string_view key, const object_meta& current, uint64_t& data_off);
    // Keeps a copy of `fd`, the file `read` came from, when it is a large plain object this shard indexes as it is.
    void keep_open(std::string_view bucket, std::string_view key, const object_meta& read, int fd, uint64_t data_off);

    // Whether the key names a file, where this shard tells at once (its own key, none waiting to be made durable);
    // nothing where stat_object has to ask.
    // What stat_object would answer, when that is known now without a wait or a read (a key of this shard and no
    // durable write pending): false otherwise. A missing bucket leaves `m` null.
    bool stat_known(std::string_view bucket, std::string_view key, st& r, const object_meta*& m) const;
    std::optional<bool> file_known(std::string_view bucket, std::string_view key) const;
    // The metadata of any object, from memory when this shard owns the key and
    // from the object's own header otherwise.
    void stat_object(std::string_view bucket, std::string_view key,
                     std::function<void(st, const object_meta&)> cb);
    // The same for a key the caller knows is another shard's, whose header is read once and kept until its owner's drop.
    void stat_foreign(std::string_view bucket, std::string_view key,
                      std::function<void(st, const object_meta&)> cb);
    // Asked by a sibling of a key this shard owns: the segment file below the bucket's directory and the batch in it
    // that hold the key's record, an empty path when its latest version is a file, or no_such_key.
    // `gen` is the log's compaction count the place holds under (bucket::seg_gen).
    void locate(std::string_view bucket, std::string_view key,
                std::function<void(st, std::string path, uint64_t pos, uint32_t len, uint32_t gen)> cb);
    st list(std::string_view bucket, const list_query& q, list_page& out) const;
    // The same walk, reported to `v` as it goes.
    st list_walk(std::string_view bucket, const list_query& q, list_visitor& v) const;

    // ── Writes ──────────────────────────────────────────────────────────────
    // Null with `why` set when the request cannot start at all; the body is
    // then fed to the returned operation.  `expected` is the size a
    // Content-Length promised, and 0 with size_known false when it is not
    // known.  `plain` is a put of an object with no condition and no
    // committer, which may take a file from the pool.  `seal`, when given, is
    // the key the body is encrypted with, whose record `meta` already carries.  `whole` is a body that is an object
    // made elsewhere, another node's or a replica, bounded as an object is rather than as one put.
    // `wide`: an object of a known size (wide_slots_from_bytes or more) whose header is to have wide slots; never a
    // part of an upload, whose place in the object its plain header's length gives.
    std::shared_ptr<put_op> begin_put(std::string_view bucket, std::string_view key,
                                      object_meta meta, uint64_t expected, bool size_known,
                                      st& why, bool plain = false, const sse_seal_spec* seal = nullptr,
                                      bool whole = false, bool wide = false);

    // The largest body a pooled file takes, since a start reads it whole to roll it forward.
    static constexpr uint64_t pooled_max = 1u << 20;

    // The one place that chooses a body's home, asked by every path that writes a body: begin_put and a drive's
    // staging.
    body_home home_for(std::string_view bucket, const body_shape& shape) const;

    // The step that makes a written body the object, run here when this shard owns the key and by the owner otherwise.
    void commit(commit_request req, std::function<void(put_result)> cb);

    // The step itself, which only the owner of the key may run.
    void commit_local(commit_request req, std::function<void(put_result)> cb);

    // `existed` says whether there was an object to remove; in a versioned bucket a delete marker is put in front of it.
    void remove(std::string_view bucket, std::string_view key, std::function<void(st, bool existed)> cb);
    // `only_if`, when given, is asked under the key's lane and keeps an object it says no to.
    void remove_local(std::string_view bucket, std::string_view key, std::function<void(st, bool existed)> cb,
                      std::function<bool(const object_meta&)> only_if = {},
                      change_cause cause = change_cause::remove, change_origin who = {});
    // The same with the version: `version_id` empty deletes the key, and otherwise removes that version for good,
    // which a retention or legal hold refuses as st::locked unless `bypass` lifts a GOVERNANCE retention.
    void remove_version(std::string_view bucket, std::string_view key, std::string version_id,
                        std::function<void(remove_result)> cb, bool bypass = false, change_origin who = {},
                        delete_condition cond = {});
    // `only_if` is asked of the version that would be removed, or of the latest before a marker covers it.
    void remove_version_local(std::string_view bucket, std::string_view key, std::string version_id,
                              std::function<void(remove_result)> cb,
                              std::function<bool(const object_meta&)> only_if = {}, bool bypass = false,
                              change_cause cause = change_cause::remove, change_origin who = {},
                              delete_condition cond = {});

    // Makes `change` of an object or of its version `version_id`, keeping its bytes, ETag and time; `cb` is told
    // the version it changed.
    void change_header(std::string_view bucket, std::string_view key, std::string version_id, header_change change,
                       std::function<void(st, std::string)> cb);
    // The step itself, which only the owner of the key may run.
    void change_header_local(std::string_view bucket, std::string_view key, std::string version_id,
                             header_change change, std::function<void(st, std::string)> cb);

    // A new file among the bucket's temporary ones, for a version's bytes written again another way; `cb` is told
    // its descriptor, -1 when it could not be made, and its name.  The bucket is held until the file is dropped or
    // put in place.
    void open_tmp(std::string_view bucket, std::function<void(int fd, std::string name)> cb);
    void drop_tmp(std::string_view bucket, const std::string& name);
    // The same for the apply journal of a commit in place of `key`, named for the key's owner, whose start applies it
    // again if it is still there.
    void open_apply_journal(std::string_view bucket, std::string_view key,
                            std::function<void(int fd, std::string name)> cb);
    // The same for the durable journal of a drive's bytes made durable without a version (drive_parts.h).
    void open_durable_journal(std::string_view bucket, std::string_view key,
                              std::function<void(int fd, std::string name)> cb);

    // ── Durable journals: bytes made durable, their version still to make ──────
    // A key a drive's staging made bytes of durable without a version (fs::staging::make_durable) is held: a stat or an
    // open of it first has its version made -- by the staging (`live`, which commits), or by the store from the journal
    // where the staging is gone (durable_orphan) or a start found it -- and is served then. Only with one shard
    // (durable_defers), where every read of the key comes through this store.
    using durable_maker = std::function<void(std::function<void()> done)>;
    bool durable_defers() const { return m_opts.nshards == 1; }
    void durable_mark(std::string_view bucket, std::string_view key, std::string journal, durable_maker live);
    // Its version was made: the key is served as the store has it, and whoever waited goes on.
    void durable_unmark(std::string_view bucket, std::string_view key);
    // Its staging ended without a version: the store makes it from the journal when the key is read, or at once.
    void durable_orphan(std::string_view bucket, std::string_view key);
    // A start's: the versions of the durable journals it found made now, not at their keys' first reads.
    void durable_settle();
    // A start's: the renames of records the last run did not finish, made or undone once the siblings answer.
    void seg_settle_moves();
    // The reads and opens held until a key's version was made.
    uint64_t durable_held() const { return m_durable_held; }
    // Whether any key waits to be made durable, so a read that finds none builds no callback.
    bool durable_any() const { return !m_durable.empty(); }
    // The stat a staging takes of its own key while it makes the version: not held.
    void stat_object_own(std::string_view bucket, std::string_view key, std::function<void(st, const object_meta&)> cb);
    // The open a handle takes of its key once a staging's commit made the version, before that commit is over: not held.
    void open_object_own(std::string_view bucket, std::string_view key, size_t prefetch, std::function<void(open_result)> cb);
    // Holds `then` until the key's version is made, where a durable journal of it is open; false where nothing holds
    // it (then the caller goes on at once). stat_object and open_object hold themselves; S3's GET and HEAD, which
    // answer from the index, ask it first.
    bool durable_hold(std::string_view bucket, std::string_view key, std::function<void()> then);
    // The bucket's own directory and its tmp/, for what a drive keeps beside its objects and the names it makes
    // there; -1 when there is no such bucket.
    int bucket_dir_fd(std::string_view bucket) const;
    int tmp_dir_fd(std::string_view bucket) const;
    // Puts the synced temporary file `tmp`, a version's bytes stored another way under the header `now`, in place
    // of the version `version_id` (empty for the latest) while the index still has it as `was`; `cb` is told
    // precondition_failed when it no longer does, and the file is gone whatever it is told.
    void replace_body(std::string bucket, std::string key, std::string version_id, object_meta was,
                      object_meta now, std::string tmp, std::function<void(st)> cb);
    // Makes `tags`, in the encoding of tags_of(), the tags of an object or of its version `version_id`.
    void set_tags(std::string_view bucket, std::string_view key, std::string version_id, std::string tags,
                  std::function<void(st, std::string)> cb, change_origin who = {})
    {
        change_header(bucket, key, std::move(version_id),
                      header_change{header_change::kind::tags, std::move(tags), false, std::move(who)}, std::move(cb));
    }
    void set_tags(std::string_view bucket, std::string_view key, std::string tags, std::function<void(st)> cb)
    {
        set_tags(bucket, key, {}, std::move(tags), [cb = std::move(cb)](st s, std::string) { cb(s); });
    }

    // Gives the object `from` the key `to` without copying a byte: its file takes the new key in a header slot, a link
    // of it is committed as `to` by that key's owner, and `from` is then removed. An object already at `to` is
    // replaced only with `replace` (precondition_failed otherwise); not_supported is a bucket that ever kept versions,
    // a tiered object or a header with no room for the slot, which the caller copies instead. A crash in between
    // leaves one of the two names, decided at the next start by whether `to` is the same file.
    void move(std::string_view bucket, std::string_view from, std::string_view to, bool replace,
              change_origin who, std::function<void(st)> cb);
    // The key's object file and its folder synced, which a relaxed commit (commit_request::relaxed) left undone: ok
    // where the key has no file now, its name replaced or removed by a commit that synced its own.
    void sync_object(std::string_view bucket, std::string_view key, std::function<void(st)> cb);
    // The step itself, which only the owner of `from` may run.
    void move_local(std::string_view bucket, std::string_view from, std::string_view to, bool replace,
                    change_origin who, std::function<void(st)> cb);

    // What a copy is to the drives. An S3 copy is one part (its ETag the MD5 of its bytes, read anew from a source of
    // parts); a drive's copy (WebDAV's COPY) keeps the source's parts and ETag, as the drive's file is the same bytes,
    // so nothing is read and a file system that shares extents clones it; a drive's rename in a bucket that keeps
    // versions is that and the same file as well, which keeps the id `meta` records.
    enum class copy_as : uint8_t { object, drive_copy, same_file };
    // A new body made of an existing object's, or of its version `src_version` when that is not empty, with the
    // metadata `meta` names and the checksum `algo` of its bytes, or none. A copy is a new file with an id of its own
    // but as `as` says.
    void copy(std::string_view src_bucket, std::string_view src_key, std::string src_version,
              std::string_view dst_bucket, std::string_view dst_key, object_meta meta, checksum_algo algo,
              std::function<void(put_result)> cb, change_origin who = {}, copy_as as = copy_as::object);
    void copy(std::string_view src_bucket, std::string_view src_key, std::string_view dst_bucket,
              std::string_view dst_key, object_meta meta, std::function<void(put_result)> cb,
              checksum_algo algo = checksum_algo::none)
    {
        copy(src_bucket, src_key, {}, dst_bucket, dst_key, std::move(meta), algo, std::move(cb));
    }

    // ── Versions ────────────────────────────────────────────────────────────
    versioning bucket_versioning(std::string_view bucket) const;
    // The delete marker that is the key's latest version, null when it has none; this shard's keys only.
    const object_meta* latest_marker(std::string_view bucket, std::string_view key) const;
    // Version `version_id` of a key this shard owns, from memory; null when there is none.
    const object_meta* find_version(std::string_view bucket, std::string_view key, std::string_view version_id) const;
    // Opens version `version_id` of any key, where its owner put it, as open_object does the latest; a delete
    // marker is no_such_key with `delete_marker` set and its metadata.
    void open_version(std::string_view bucket, std::string_view key, std::string version_id, size_t prefetch,
                      std::function<void(open_result)> cb);
    // The metadata of version `version_id` of any key; a delete marker is st::delete_marker with its metadata.
    void stat_version(std::string_view bucket, std::string_view key, std::string version_id,
                      std::function<void(st, const object_meta&)> cb);
    // This shard's part of ListObjectVersions.
    st list_versions(std::string_view bucket, const version_query& q, version_page& out) const;
    // Each key at or after `from` under `prefix` with versions behind its latest or a delete marker as its latest,
    // with its latest object (null when that is a marker) and its other versions newest first, at most `max_keys`;
    // the key to go on at, empty when there are no more.
    using version_walk = std::function<void(const std::string& key, const object_meta* latest,
                                            const version_list& versions)>;
    std::string walk_versioned_keys(std::string_view bucket, std::string_view prefix, std::string_view from,
                                    size_t max_keys, const version_walk& fn) const;

    // ── Reads ───────────────────────────────────────────────────────────────
    // Opens the object's file and reads its header, with up to `prefetch` bytes
    // of the body behind it; the caller closes the descriptor.
    // `keep` false reads another shard's key without keeping its place, so its owner is not asked to hold this shard.
    void open_object(std::string_view bucket, std::string_view key, size_t prefetch,
                     std::function<void(open_result)> cb, bool keep = true);

    store_totals totals() const;
    // The filesystem syncs --fsync interval made, and those that failed.
    uint64_t syncfs_rounds() const { return m_syncfs_rounds.load(std::memory_order_relaxed); }
    // The syncs the segment logs made (their records' and their directories'), and the appends that made none.
    uint64_t seg_syncs() const;
    uint64_t seg_skipped_syncs() const { return m_seg_skipped; }
    uint64_t syncfs_failed() const { return m_syncfs_failed.load(std::memory_order_relaxed); }
    const store_options& options() const { return m_opts; }

    // The quota may move under a serving store; what is held stays held.
    void set_max_bytes(uint64_t bytes) { m_opts.max_bytes = bytes; }

    // Where a body's digests are taken when it is big, and the segment logs' rooms of zeros written; null takes them
    // in line.
    void set_hash_pool(hash_pool* pool);
    // The end of a loop turn: what the segment logs took this turn submitted, one chain a log.
    void on_loop_turn();

    // This shard's keys of `bucket` whose folding is `folded` (fold_key's), other than `folded` itself, for a file
    // protocol that ignores case (share_P76 6, "Groß/Klein"); every shard asked holds its own.
    std::vector<std::string> folded_keys(std::string_view bucket, std::string_view folded);
    // A key's folding: NFC and Unicode's simple case folding, the key itself when it is no UTF-8.
    static std::string fold_key(std::string_view key);
    // What this shard holds of `bucket`, of the bucket owner's buckets and of the store, beside the limits each is held
    // to in all (not this shard's share of them; 0 for none): what the file layer's free space is made from.
    struct space_report
    {
        uint64_t bucket_bytes{0}, bucket_limit{0};
        uint64_t owner_bytes{0}, owner_limit{0};
        uint64_t store_bytes{0}, store_limit{0};
    };
    space_report space_of(std::string_view bucket) const;
    // This shard's key of `bucket` whose file has the id `fid`, empty for none -- and for one of another generation
    // (file_generation) than `*gen`, a file made again under the id, when `gen` is given.
    std::string key_of_id(std::string_view bucket, uint64_t fid, const uint32_t* gen = nullptr);
    // The changes this shard made under `folder` of `bucket` since it started ("" the root, else ending in '/').
    uint64_t folder_change_count(std::string_view bucket, std::string_view folder);
    // When this shard last made, removed or replaced a name in `folder` since it started; 0 if it has not.
    int64_t folder_named_ms(std::string_view bucket, std::string_view folder);
    // The syncs the changes answered before them left (change_origin::until_flush, a relaxed commit), made as one
    // syncfs of the store's file system, which covers every shard's: `cb` once one that began after this call is
    // done. Calls while one runs wait for the next, together. The runtime runs one a few milliseconds after the first
    // such change (its group-commit window), so a crash of the machine loses those milliseconds at most.
    void sync_names(std::function<void(st)> cb);
    // Whether one syncfs makes what this store wrote durable: not on FUSE, which may take syncfs as nothing.
    bool syncfs_covers() const { return m_syncfs_covers; }
    bool names_unsynced() const { return m_names.pending(); }
    // A change left its syncs to sync_names; the sweep is woken for the group sync that makes them within a second.
    void names_unsynced_now()
    {
        // Under interval the syncer's rounds cover the change and under never the kernel's writeback: no group sync.
        if (m_opts.sync != sync_mode::always)
            return;
        const bool first = !names_unsynced();
        m_names.changed();
        ++m_totals.names_unsynced;
        if (first && m_names_listener)
            m_names_listener();
    }
    // Told when a change first leaves its syncs, so the runtime opens its group-commit window.
    void set_names_listener(std::function<void()> fn) { m_names_listener = std::move(fn); }
    // Those moments written into the folders' markers (their modify and change time), each folder once, and `then`
    // once every change is answered: a second's names in a folder cost its marker one header write (the sweep's),
    // and a stop writes what is left, so a folder's time outlives a restart. A folder without a marker is skipped.
    void write_folder_times(std::function<void()> then);
    bool folder_times_due() const { return !m_folder_times_due.empty(); }
    // The moments not yet written, taken (a stop keeps them in a file of its own, whose next start gives them back);
    // and one given back: the folder's time from now on, and due to its marker again.
    std::vector<std::tuple<std::string, std::string, int64_t>> take_folder_times_due();
    void restore_folder_time(std::string_view bucket, std::string_view folder, int64_t ms);
    // Told when a folder's moment is first due, so the runtime's sweep runs.
    void set_folder_due_listener(std::function<void()> fn) { m_folder_due_listener = std::move(fn); }
    // When this shard started, in ms: a folder's change value counts on from it, so a restart never goes back.
    uint64_t started_ms() const { return m_started_ms; }

    // A change of a key this shard keeps, numbered in the order this shard made them since it started (share_P76
    // 8.2.7): whether the key is gone after it (removed, or a delete marker its latest).
    struct change_event
    {
        uint64_t    seq{0};
        std::string bucket;
        std::string key;
        bool        removed{false};
    };
    // The last changes this shard keeps (store_options::changes_kept); one asked about before the oldest is answered
    // "list again".
    size_t changes_kept() const { return m_opts.changes_kept; }
    // The changes of `bucket` under `prefix` numbered after `after`, oldest first, at most `max` (`more` where there
    // are others); false where this shard no longer keeps all of them (`after` before the bucket's newest change
    // let go of, or a number it never gave).
    bool changes_after(std::string_view bucket, std::string_view prefix, uint64_t after, size_t max,
                       std::vector<change_event>& out, bool& more) const;
    // The number to ask changes_after from for what comes next under `prefix`: its newest change kept, or where it
    // has none the bucket's newest change let go of.
    uint64_t changes_mark(std::string_view bucket, std::string_view prefix) const;

    // ─── The stream area (object_store_streams.cpp) ─────────────────────────
    // A file's named streams, by its id (file_id_of) and the stream's name: written whole (no_such_key, too_large past
    // stream_max_bytes, storage_full), read whole, removed, listed; on the thread for blocking calls.
    static constexpr size_t stream_max_bytes = 64ull << 20;
    void stream_write(std::string_view bucket, uint64_t fid, std::string name, std::string data,
                      std::function<void(st)> cb);
    void stream_read(std::string_view bucket, uint64_t fid, std::string name, std::function<void(st, std::string)> cb);
    void stream_remove(std::string_view bucket, uint64_t fid, std::string name, std::function<void(st)> cb);
    void stream_names(std::string_view bucket, uint64_t fid, std::function<void(st, std::vector<std::string>)> cb);
    // Every stream of the file `fid`, once the file itself is gone; no answer waits for it, a drop of the bucket does.
    void streams_drop(std::string_view bucket, uint64_t fid);
    // The file ids this shard's stream area of `bucket` holds streams of, each stream file last changed before
    // `before_ms` (ms since 1970): what the sweep for streams whose file is gone looks at.
    void stream_fids(std::string_view bucket, int64_t before_ms, std::function<void(st, std::vector<uint64_t>)> cb);
    static std::string stream_rel_path(uint64_t fid, std::string_view name);
    // Where a call that blocks without an io_uring op runs (a clone, a ranged copy): the runtime's thread for them,
    // asked for when first needed; null from it, or none set, and a copy goes through the loop.
    void set_blocking_pool(std::function<hash_pool*()> pool) { m_blocking = std::move(pool); }
    hash_pool* hashes() const { return m_hash; }
    // False once the store is gone, for work of a caller's that outlives a callback.
    const std::shared_ptr<bool>& alive_token() const { return m_alive; }

    // Whether anything is still being written, which a clean stop must wait out.
    bool busy() const;
    // Busy with anything but a journal write: what a clean stop cannot wait out.
    bool working() const;

    // Bodies on their way in across every bucket, for a cap on what streaming puts hold.
    uint32_t active_puts() const { return m_puts_active; }

    uint64_t now_ms() const;

    // The name of a fresh file in a bucket's tmp directory, named for this shard
    // so a restart removes only the files its own uploads left.
    std::string tmp_name() const;

    // Bytes something outside the object namespace holds on the disk, counted
    // against the quota until they are given back.
    void hold_bytes(uint64_t n) { m_reserved += n; }
    // The same, refused (false, nothing held) when it would carry this shard past --max-bytes.
    bool try_hold_bytes(uint64_t n)
    {
        if (m_opts.max_bytes && m_totals.bytes + m_reserved + n > quota())
            return false;
        m_reserved += n;
        return true;
    }
    void release_bytes(uint64_t n) { m_reserved -= std::min(m_reserved, n); }

private:
    friend class put_op;
    friend struct test_access<object_store>;
    struct bucket;
    struct lane;
    static inline uint64_t s_bucket_gen = 0;

    // The journal of one bucket.
    struct journal
    {
        int         fd{-1};
        uint64_t    off{0};
        uint64_t    records{0};
        std::string pending;
        uint64_t    pending_records{0};
        std::vector<std::function<void(bool)>> pending_cbs;
        std::string inflight;
        uint64_t    inflight_records{0};
        std::vector<std::function<void(bool)>> inflight_cbs;
        bool        writing{false};
        bool        frozen{false};
        // Written and not yet synced: the records a crash may take, which the
        // next start finds again by reading the object files.
        bool        dirty{false};
        uint64_t    dirty_bytes{0};
        // Run once the journal has nothing queued, in flight or unsynced.
        std::vector<std::function<void()>> idle_cbs;
        // Records the next compaction may not be attempted before.
        uint64_t    compact_after{0};
    };

    struct bucket
    {
        std::string name;
        // This shard's keys a lookup that ignores case finds by their folding (NFC, simple case folding), for every
        // key whose folding is not itself; made at the first such lookup, kept with the index after it.
        std::unordered_map<std::string, std::vector<std::string>> folded;
        bool        folded_built{false};
        // This shard's keys by their file id (file_id_of), the latest object of each: the file layer's way back from
        // an id to a name (SMB FILE_OPEN_BY_FILE_ID, NFS handles, AAPL resolve-id); made at the first such lookup.
        std::unordered_map<uint64_t, std::string> by_id;
        bool        by_id_built{false};
        // Changes this shard made under each folder ("" the bucket's root, else ending in '/'), counted at every
        // folder above a changed key: what the file layer's change attribute of a folder is made from (fs_notify).
        std::unordered_map<std::string, uint64_t> folder_changes;
        // When this shard last made, removed or replaced a name in each folder ("" the root, else ending in '/'): a
        // folder's modify and change time past its marker's (xfstests generic/309), as a local file system's are.
        std::unordered_map<std::string, int64_t> folder_named_ms;
        // Tells this bucket from one made again under its name.
        uint64_t    gen{++s_bucket_gen};
        int64_t     created_ms{0};
        std::string owner;
        int         dir_fd{-1};
        int         data_fd{-1};
        int         tmp_fd{-1};
        std::map<std::string, object_meta, std::less<>> objects;
        // Files a drive is writing on this shard with no object yet (begin_upload), by key.
        std::map<std::string, object_meta, std::less<>> uploads;
        uint64_t    bytes{0};
        journal     j;
        // Keys with a commit in flight, and what waits behind each.
        std::unordered_map<std::string, std::vector<std::function<void()>>, string_hash, string_equal> lanes;
        uint32_t    active_puts{0};
        uint32_t    active_ops{0};
        bool        closing{false};
        std::shared_ptr<const cors_config> cors;
        std::shared_ptr<const lifecycle_config> lifecycle;
        std::shared_ptr<const bucket_policy> policy;
        // The bucket's own Tagging document, as it was set.
        std::shared_ptr<const std::string> tagging;
        // Its object lock configuration, which once set is never removed.
        std::shared_ptr<const lock_config> lock;
        std::shared_ptr<const notify_config> notify;
        std::shared_ptr<const replication_config> replication;
        std::shared_ptr<const bucket_quota> quota;
        std::shared_ptr<const website_config> website;
        std::shared_ptr<const public_access_block> public_access;
        std::shared_ptr<const logging_config> logging;
        object_ownership ownership{object_ownership::unset};
        std::shared_ptr<const acl_list> acl;
        versioning  vstate{versioning::off};
        // Per key, every version but a latest that is not a delete marker, newest first: the key's
        // noncurrent versions, behind its latest when that is a marker; empty unless the bucket was versioned.
        std::map<std::string, version_list, std::less<>> versions;
        // The documents, a bit per kind, this shard may hold an old copy of, and the change each is waiting on.
        uint16_t    doc_doubt{0};
        uint64_t    doc_doubt_seq[std::size(all_bucket_docs)]{};
        // New objects are encrypted with the master key when they ask for nothing else.
        bool        encrypts{false};
        std::shared_ptr<const encryption_config> encryption;
        // How many entries `versions` holds across its keys.
        uint64_t    nversions{0};
        // The compaction's cursor: the key it goes on at, in objects and then in versions, valid while journal.frozen.
        std::string dump_key;
        bool        dump_versions{false};
        bool        dump_done{false};
        int         dump_fd{-1};
        uint64_t    dump_off{0};
        // pool/, made by the first refill, and its empty files, open, whose
        // names a sync of pool/ has made durable.
        int         pool_fd{-1};
        std::vector<std::pair<std::string, int>> pool;
        uint32_t    pool_making{0};
        // Syncs of pool/: whoever asks while one runs is covered by the next.
        bool        pool_syncing{false};
        std::vector<std::function<void(bool)>> pool_sync_next;
        // Work behind an answer (a lane held for its events, streams being removed), and what waits for none to be left.
        uint32_t    settling{0};
        std::vector<std::function<void()>> settled_cbs;
        // This shard's segment log of the bucket (seg/<nshards>.<shard>/), opened at its first record, and the keys
        // whose latest version is a record of it, at the record's offset: an entry here means no file under data/.
        std::unique_ptr<seglog::log> seg;
        std::unordered_map<std::string, seg_loc, string_hash, string_equal> seg_at;
        // Counted up by each compaction applied, which moves records: a place found under an older count is asked of
        // the log again.
        uint32_t    seg_gen{0};
        // Other shards' segment files of the bucket that this shard read records from, kept open by path with their
        // owner's count, so a read of one is a pread alone.
        std::vector<std::shared_ptr<seg_file>> seg_files;
        // The bytes of its records that no key reads, the bytes its active segment holds, which the store rolls
        // itself so the new file's directory is synced, and whether a compaction of it is under way.
        uint64_t    seg_dead{0};
        uint64_t    seg_active{0};
        bool        seg_compacting{false};
        // The dead bytes in the active segment (its base), which no compaction reaches before it is sealed.
        uint64_t    seg_dead_active{0};
        int64_t     seg_active_base{-1};
        // The end of the segment the store last sealed, which a compaction waits to be durable so it can take it.
        int64_t     seg_roll_end{0};
        // Every dead byte counted so far, and those the last compaction saw and could not free (a tombstone younger
        // than its horizon), which wait for a compaction that other dead bytes call for.
        uint64_t    seg_dead_added{0};
        uint64_t    seg_dead_stuck{0};
        // When the last compaction that was applied had been planned: a tombstone older than it ended records that
        // compaction already let go of, durably, so the next one may drop it.
        int64_t     seg_cleaned_ms{0};
        bool        seg_failed{false};
        // The log's directory syncs under way through the ring, which every record's answer waits for, and those answers.
        uint32_t    seg_dirs_pending{0};
        bool        seg_dirs_failed{false};
        std::vector<std::function<void(bool)>> seg_after_dirs;
        // Some shard made the bucket's seg/, so a read of another shard's key that finds no file asks its owner.
        bool        seg_seen{false};
        // Renames of records a start found unfinished (old key, new key), which seg_settle_moves makes or undoes.
        std::vector<std::pair<std::string, std::string>> seg_moves;
        // Records whose rename is under way: a second rename of one is busy, as a file's whose slot is written.
        std::unordered_set<std::string, string_hash, string_equal> seg_renaming;
        // Old keys of renamed records whose tombstone, once written, ends their mark too, so no batch of its own does.
        std::unordered_set<std::string, string_hash, string_equal> seg_unmark_with_end;
    };

    bucket* find_bucket(std::string_view name);
    const bucket* find_bucket(std::string_view name) const;

    // Startup, blocking.
    // Takes this shard's lock, and waits out every process still holding a shard's lock under another shard count.
    bool lock_shard(std::string& err);
    struct recovering;
    bool recover_bucket(const std::string& name, recovery_report& rep, std::vector<recovering>& out,
                        std::string& err);
    bool finish_bucket(recovering& r, recovery_report& rep, std::string& err);
    bool load_journal(bucket& b, std::string& bad_why, bool& torn, bool& corrupt, bool& other_layout,
                      uint32_t& format, recovery_report& rep);
    // Makes the versions the walk found of a bucket that has versions/ its index, and repairs what a crash left of them.
    void load_versions(recovering& r, recovery_report& rep, bool& changed);
    // Reads every object file of the buckets that need it, on threads; false when a directory could not be read whole.
    bool reconcile_with_files(std::vector<recovering>& rs, recovery_report& rep, std::string& err);
    bool rewrite_journal_sync(bucket& b, std::string& err);

    // The journal.
    // `cb` may be empty: the object files are the truth, so a caller that has made its change
    // durable does not wait for the record.
    void journal_append(bucket& b, std::string_view record, std::function<void(bool)> cb);
    // Writes and syncs what is queued, blocking, for a stop; false if a journal is busy.
    bool settle_journals();
    void journal_kick(bucket& b);
    bool compact_due(const bucket& b) const;
    void maybe_compact(bucket& b);

    // The pool of pre-made files for small puts, and the syncs of pool/ they need.
    bool take_pooled(bucket& b, std::string& name, int& fd);
    void pool_refill(bucket& b);
    void pool_open_dir(bucket& b);
    void pool_close(bucket& b);
    void sync_pool(bucket& b, std::function<void(bool)> cb);
    void sync_pool_round(const std::string& bucket_name);
    // Removes a temporary file, and for a pooled one waits until the removal is durable.
    void drop_tmp(bucket& b, const std::string& tmp, bool pooled, std::function<void()> then);
    // What every step of a commit shares, so a step's callback holds one pointer and not copies of the rest.
    struct commit_state
    {
        std::shared_ptr<bool>           alive;
        commit_request                  req;
        std::function<void(put_result)> cb;
        std::string                     rel;
        // The syncs a pooled commit hands the lane on after, and whether every one of them held.
        int                             syncs_left{2};
        bool                            synced{true};
        // The events the commit staged, 0 for none.
        uint64_t                        ticket{0};
    };
    using commit_ptr = std::shared_ptr<commit_state>;
    // The lane is handed on and the bucket released once nothing of the commit is left to do; `made` says whether
    // the object changed, for the events it staged.
    void commit_release(const commit_state& c, bool made);
    // The commit's own steps once its events are staged and its body is synced.
    void commit_staged(const commit_ptr& c, bool restamp);
    // commit_staged's rename into the object's directory, `leaf` the directory opened for its sync (-1: none to make).
    void commit_into(const commit_ptr& c, int leaf, st why);
    // Gives a versioned commit the version it writes, true when that is not the one its header was written with.
    bool decide_version(const bucket& b, commit_request& rq) const;
    // The change a commit makes, as its events describe it.
    static change_note commit_note(const commit_request& rq);
    // Every way out but a pooled commit's answer, which releases before the caller hears because it may start the next operation.
    void commit_done(const commit_ptr& c, st s);
    // A refusal after the body was synced, which for a pooled file first makes its removal durable.
    void commit_refuse(const commit_ptr& c, st s);
    // The rest of a pooled commit once its rename is done: the answer, then the syncs.
    void commit_pooled(bucket& b, const commit_ptr& c, int leaf);
    // A commit in place, under the key's lane: the file taken under a lease while it is still the base, the journal
    // applied and synced, then indexed as a put.
    void commit_apply(const commit_ptr& c);
    void open_tmp_named(std::string_view bucket, std::string name, std::function<void(int fd, std::string name)> cb);
    void commit_applied(const commit_ptr& c, int64_t r);
    // The apply journals a crash left in the bucket's tmp/, of keys this shard owns, applied again before it serves.
    uint64_t replay_apply_journals(bucket& b, const std::string& tmp_path);
    // `versioned` keeps the version a pool file replaces, as a versioned commit would have.
    uint64_t roll_forward_pooled(bucket& b, std::unordered_set<std::string, string_hash, string_equal>& keep, bool versioned);
    void compact_step(std::shared_ptr<bool> alive, const std::string& name);
    void compact_finish(const std::string& name, bool ok);

    // Per-key serialisation of the steps that make an object visible.
    void lane_enter(bucket& b, const std::string& key, std::function<void()> run);
    void lane_leave(const std::string& bucket_name, const std::string& key);

    void ensure_dirs(const std::string& bucket_name, const std::string& rel,
                     std::function<void(int leaf_fd, st)> cb, bool repaired = false);
    void apply_put(bucket& b, const std::string& key, const object_meta& meta);
    // ── The segment log (object_store_seg.cpp) ──────────────────────────────
    // The bucket's log, opened or made at its first record; null when it cannot be, and the body then has a file.
    seglog::log* seg_log(bucket& b);
    std::string seg_dir(const bucket& b) const;
    // The bytes a record of `key` holding `m`'s image takes in its log, for the count of what no key reads.
    static uint64_t seg_record_bytes(std::string_view key, const object_meta& m);
    // The record of `key` let go of, its bytes counted as dead; called where the key's latest version changes.
    void seg_forget(bucket& b, std::string_view key);
    // A compaction of the log begun on a thread once more than half its bytes are read by nobody.
    void seg_maybe_compact(bucket& b);
    // `dirs` synced one after another on the ring, then `done`; the bucket's records are answered only after.
    void seg_sync_dirs(bucket& b, std::vector<std::string> dirs, std::function<void(bool)> done = {});
    // Appends `key`'s record (`image`, or a tombstone when null) and runs `then(offset)` once it is durable, -1 when
    // the log failed.
    // `also_end`, when given, is a second key whose tombstone goes in the same batch.
    void seg_append(bucket& b, const std::string& key, const std::string* image, int64_t mtime_ms,
                    std::function<void(const seg_loc& at)> then, bool dead = false, std::string_view also_end = {});
    // The log key of the mark a rename of the record `from` leaves until its old key is gone: no valid key starts so.
    static std::string seg_move_key(std::string_view from) { return "\xff" + std::string(from); }
    // The rename mark of `from` ended, not waited for: a start that still finds it only asks again.
    void seg_unmark(std::string_view bucket, std::string_view from);
    // The key's record ended by a durable tombstone before a file takes its place; at once when it has none.
    void seg_end_record(bucket& b, const std::string& key, int64_t mtime_ms, std::function<void(bool)> then);
    // A commit of a body that is a record: appended, durable, then the key's old file removed, then indexed.
    void commit_seg(const commit_ptr& c);
    // A commit whose record cannot be one after all (a log that failed, a bucket versioned since): its image written
    // to a file in tmp/ and committed as a body is.
    void seg_to_tmp(const commit_ptr& c, bool restamp);
    // The key's file under data/ removed and its directory synced, before the record that replaced it is answered.
    void seg_drop_file(bucket& b, const std::string& key, std::function<void(bool)> then);
    // The key's record opened as open_object opens a file: the descriptor of its segment, the body at data_off.
    void open_seg(bucket& b, const std::string& key, seg_loc& at, size_t prefetch, std::function<void(open_result)> cb);
    // A sibling's read of another shard's key that found no file: the record asked of its owner, read where it lies.
    void open_foreign_seg(std::string bucket, std::string key, size_t prefetch, int tries, uint64_t epoch,
                          std::function<void(open_result)> cb);
    // Another shard's key read by this one: its file, and when there is none and the bucket has records, its record.
    void open_foreign(std::string bucket, std::string key, size_t prefetch, uint64_t epoch,
                      std::function<void(open_result)> cb);
    // The record of `key` at `pos` of the open file `f`; `done` is told false when what lies there is no record of it.
    void read_seg_file(std::shared_ptr<seg_file> f, std::string key, uint64_t pos, uint32_t len, size_t prefetch,
                       std::function<void(bool, open_result)> done);
    // Whether some shard has made the bucket's seg/; looked for until it is there.
    bool seg_seen(std::string_view bucket);
    // `then` once the key's latest version is a file of its own: at once when it is, after seg_out when it is a record.
    void as_file(std::string_view bucket, const std::string& key, std::function<void(st)> then);
    // The key's record written to a file of its own, synced and named, then ended by its tombstone; run under the
    // key's lane by whatever changes an object where it lies.
    void seg_out(bucket& b, const std::string& key, std::function<void(st)> then);
    // A put record of `key` for the journal, a segment put when the key's latest version is a record.
    void encode_latest(std::string& out, const bucket& b, const std::string& key, const object_meta& m) const;
    // At open, before a bucket's files are read: the records of its logs of another shard count written out to files.
    bool seg_convert(const std::string& base, recovery_report& rep, std::string& err);
    // At open, after them: the bucket's log of this split opened, and with `replay` its records taken as the index.
    bool recover_seg(bucket& b, bool replay, recovery_report& rep, std::string& err);
    void apply_delete(bucket& b, const std::string& key);
    // Opens the object file at `rel` below `dir_fd` and reads its header, which must be `key`'s.
    void open_file(int dir_fd, std::string rel, std::string key, size_t prefetch, std::function<void(open_result)> cb);
    // An open_file's key, answer and header buffer, held once by its reads.
    struct open_file_state;
    // The header read of an open file, `want` bytes; again, longer, when the header is longer than that.
    void open_file_read(const std::shared_ptr<open_file_state>& s, size_t want);

    // The versioned halves of a commit and a delete, run under the key's lane by its owner.
    struct vop;
    // Whether the key is written and deleted as a versioned one.
    static bool versioned(const bucket& b, std::string_view key)
    {
        return b.vstate != versioning::off || (!b.versions.empty() && b.versions.contains(key));
    }
    // The order of the newest version `key` has, zero for none.
    static uint64_t newest_seq(const bucket& b, std::string_view key);
    // The version a new latest of `key` is given, newer than every one it has: `source_id`, a replica's id at its
    // source, when that still is, and `exact`, the version another node of the cluster gave the write, always.
    version_tag next_version(const bucket& b, const std::string& key, bool marker, std::string_view source_id = {},
                             const version_tag* exact = nullptr) const;
    // What another node's write of `key` comes to here: ok, precondition_failed when what this node has is newer or
    // removed it after, and unavailable for a version a bucket that has not yet heard of its versioning cannot keep.
    st cluster_verdict(const bucket& b, const std::string& key, const object_meta& meta, const cluster_stamp& s) const;
    // Notes that `key`, or its version `id`, was removed at `when_ms`, so an older write of it that crosses the removal
    // on its way from another node is not made; kept a day, and only by a node of a cluster.
    void note_removed(const std::string& bucket, const std::string& key, std::string_view id, int64_t when_ms);
    int64_t removed_at(const std::string& bucket, const std::string& key, std::string_view id) const;
    // Whether the version a writer put in a body's header is one the owner can give it as it stands.
    bool stamp_holds(const bucket& b, const std::string& key, const object_meta& meta) const;
    // The index's other versions of a key, each change journaled: `m` in its place by order, or the version `id` gone.
    void version_add(bucket& b, const std::string& key, const object_meta& m);
    void version_drop(bucket& b, const std::string& key, std::string_view id);
    // The same on a list alone, for the journal's replay: the version of `m`'s id replaced, or false when it was not there.
    static bool place_version(version_list& list, const object_meta& m, uint64_t* replaced_size = nullptr);
    static bool erase_version(version_list& list, std::string_view id, uint64_t* size = nullptr);
    // Where version `id` is in a list, by the order its id begins with; the null version, which has none, by a walk.
    static version_list::const_iterator version_in(const version_list& list, std::string_view id);
    // `restamp` writes the header again for the version `meta` now holds; `release(made)` is told whether the key
    // changed, before the answer.
    void commit_versioned(std::string bucket, std::string key, std::string tmp, bool pooled, object_meta meta,
                          bool restamp, std::function<void(bool made)> release, std::function<void(put_result)> cb);
    // `release` is handed the events the removal staged, and whether the key changed, before the answer.
    void remove_versioned(std::string bucket, std::string key, std::string version_id,
                          std::function<bool(const object_meta&)> only_if, bool bypass, change_cause cause,
                          change_origin who, std::function<void(uint64_t ticket, bool made)> release,
                          std::function<void(remove_result)> cb, delete_condition cond = {});
    void vop_header(std::shared_ptr<vop> v);
    void vop_copy(std::shared_ptr<vop> v, int src, uint64_t data_off);
    void vop_install(std::shared_ptr<vop> v);
    // A version older than the key's newest, which only another node's write is, goes in behind the latest.
    void vop_behind(std::shared_ptr<vop> v);
    // A pooled version renamed into place: the answer, then the syncs, then the lane.
    void vop_pooled(std::shared_ptr<vop> v, bool drop_null);
    void vop_end(std::shared_ptr<vop> v, st s);
    // The index's half of a new latest, which `meta` is, once its file is in place.
    void version_install(bucket& b, const std::string& key, const object_meta& meta);
    // The index's half of a version removed for good, promoting the one behind it; true when the latest changed.
    bool version_forget(bucket& b, const std::string& key, const std::string& id);
    // A read of a version where it is, and where it moved to if a rename took it meanwhile.
    struct version_probe;
    void version_probe_step(std::shared_ptr<version_probe> p);
    // The bytes of noncurrent versions, counted with the bucket's.
    void version_bytes(bucket& b, int64_t delta);
    // A header change whose header is read: written into one of its slots, or the object written again with it.
    struct move_state;
    void move_slot(std::shared_ptr<move_state> mv);
    void move_record(std::shared_ptr<move_state> mv, std::function<void()> by_file);
    void move_commit(std::shared_ptr<move_state> mv);
    void move_back(std::shared_ptr<move_state> mv, st why);
    void move_drop_old(std::shared_ptr<move_state> mv);
    void move_end(std::shared_ptr<move_state> mv, st s);
    struct tag_change;
    void tags_in_place(std::shared_ptr<tag_change> tc, std::string slot, uint64_t at);
    void tags_rewrite(std::shared_ptr<tag_change> tc, uint64_t data_off);
    void tags_written(std::shared_ptr<tag_change> tc, st s, bool changed);
    // Runs `next` once every sibling has dropped its copy of a key this shard just changed.
    void invalidate_siblings(const std::string& bucket_name, const std::string& key, std::function<void()> next);

    // What a quota lets this shard hold: an equal share, since the shards
    // cannot see each other's bytes.
    uint64_t quota() const;
    void create_bucket_impl(std::string name, bool adopt, int64_t created_ms, std::string owner,
                            std::function<void(st)> cb);
    void forget_bucket(const std::string& name);

    event_loop*   m_loop;
    file_io*      m_io;
    store_options m_opts;
    int           m_root_fd{-1};
    bool          m_syncfs_covers{true};
    // An exclusive flock on .lock.<shard>, holding the shard count, from open until close has written or declined the marker.
    int           m_lock_fd{-1};
    // Before the buckets, so the logs they hold go before the ring they were written through.
    std::unique_ptr<seglog::ring_owner> m_seg_ring;
    uint64_t m_seg_dir_syncs{0};
    uint64_t m_seg_skipped{0};
    // When a descriptor a compaction let go of may first be closed, INT64_MAX when none waits.
    int64_t m_seg_reap_ms{INT64_MAX};
    std::map<std::string, std::unique_ptr<bucket>, std::less<>> m_buckets;
    // The buckets being made, each with the creates that came while it was.
    std::unordered_map<std::string, std::vector<std::function<void(st)>>, string_hash, string_equal> m_creating;
    shard_peers* m_peers{nullptr};
    hash_pool*   m_hash{nullptr};
    std::function<hash_pool*()> m_blocking;
    uint64_t     m_started_ms{0};
    // Every folder above `key` counts one change more.
    void count_change(bucket& b, std::string_view key);
    // The folder `key` is named in has a name made, removed or replaced now.
    void name_change(bucket& b, std::string_view key);
    // Folders whose marker is to take a moment (write_folder_times): bucket '\0' folder, and the moment.
    std::map<std::string, int64_t> m_folder_times_due;
    // sync_names: the group commit of those changes (shared/persist/group_sync.h), each sync a syncfs on the pool.
    persist::group_sync m_names{[this](std::function<void(bool)> done) { names_syncfs(std::move(done)); }};
    void names_syncfs(std::function<void(bool)> done);
    std::function<void()> m_folder_due_listener;
    std::function<void()> m_names_listener;
    // The change of `key` kept in the ring, gone or not as the bucket holds it now.
    void note_change(const bucket& b, const std::string& key);
    std::deque<change_event> m_changes;
    uint64_t m_change_seq{0};
    // By bucket, the number of its newest change let go of, which changes_after cannot answer from: a change of
    // another bucket leaving the ring does not make a quiet bucket's marks stale.
    std::unordered_map<std::string, uint64_t> m_changes_lost;
    uint64_t changes_lost(std::string_view bucket) const;
    // One step of the stream area on the blocking thread (or in line without one), answered on the loop.
    void stream_job(std::string_view bucket, std::function<st(int bucket_dir)> work, std::function<void(st)> cb);
    std::function<bool(std::string_view)> m_drop_guard;
    std::function<void(const std::string&)> m_forget_listener;
    std::function<void(const std::string&, const std::string&)> m_key_listener;
    std::function<void()> m_lifecycle_listener;
    std::function<uint64_t(std::string_view owner)> m_owner_quota;
    // Whether `add` more bytes, `held` of them taking the place of bytes that go, and one more object or version when
    // `grows`, fit the bucket's quota and its owner's.
    st quota_room(const bucket& b, uint64_t add, uint64_t held, bool grows) const;
    change_sink* m_sink{nullptr};
    bool         m_mirror{false};
    // The removals note_removed() keeps, by bucket NUL key NUL id, each with when it was noted, and in that order; the
    // file they are noted in, and how many were noted there since it was last written whole.
    std::unordered_map<std::string, std::pair<int64_t, int64_t>, string_hash, string_equal> m_removed;
    std::deque<std::pair<int64_t, std::string>> m_removed_order;
    int          m_removed_fd{-1};
    uint64_t     m_removed_appends{0};
    // Writes the removals kept to the file whole, which then holds nothing else.
    bool write_removed();
    // Stages the events and copies of a change of an object about to be made under its key's lane, 0 when the bucket
    // makes none.
    uint64_t stage_change(const bucket& b, const change_note& n);
    // The answer of a change that staged events waits for them to be durable.
    void after_staged(uint64_t ticket, std::function<void()> answer);
    // The key's lane is handed on once whether the change was made is durable, so no later change of the key reaches
    // the disk while a crash would leave its events undecided.
    void lane_settle(const std::string& bucket_name, const std::string& key, uint64_t ticket, bool made);
    // One piece of work left behind an answer is over, and a drop that waited for the bucket to settle goes on.
    void settle_end(const std::string& bucket_name);
    // True when a test aid takes the change over: it dies once the events are durable and before the change is made.
    bool killed_after_event(uint64_t ticket, std::string_view key);
    // The answer to a tag change, which waits for its event and its copy when the bucket has a notification or a
    // replication configuration.
    std::function<void(st, std::string)> noted_header(const bucket& b, std::string_view key, const header_change& c,
                                                      std::function<void(st, std::string)> cb);
    // A test hook: a commit of a key with this prefix kills the process after
    // its rename and before its journal record.
    std::string m_kill_after_rename;
    // SOCKETLEY_STORAGE_KILL_IN_MOVE "<step>:<key prefix>": the process killed at that step of a rename of a key with
    // the prefix (slot: the old key's header names the new one, synced; link: the second name in tmp/; committed: the
    // new key's owner answered the commit; removed: the old name gone) -- each crash point of a rename (8.2.3), for a
    // test that restarts and looks.
    std::string m_kill_in_move;
    void kill_in_move(std::string_view step, std::string_view from) const;
    // A test's: the worker dies after the first range of a commit in place of a key under this prefix is written.
    std::string m_kill_mid_apply;
    bool        m_apply_no_lease{false};
    struct durable_entry
    {
        std::string journal;
        durable_maker live;
        bool making{false};
        std::vector<std::function<void()>> waiters;
    };
    // bucket \0 key
    std::unordered_map<std::string, durable_entry> m_durable;
    uint64_t m_durable_held{0};
    void durable_made(const std::string& k);
    // A start's: the durable journals of the bucket's tmp/ this shard owns, each a key held until its version is made.
    void find_durable_journals(bucket& b, const std::string& tmp_path);
    // The version a durable journal says, made by the store: the object's file it was written over, the records in it,
    // digested, committed as the key's object; a journal over another version is stale and goes.
    void durable_rebuild(const std::string& bucket, const std::string& key, const std::string& journal,
                         std::function<void()> done);
    void stat_object_now(std::string_view bucket, std::string_view key, std::function<void(st, const object_meta&)> cb);
    void open_object_now(std::string_view bucket, std::string_view key, size_t prefetch, std::function<void(open_result)> cb,
                         bool keep = true);
    // Test hooks for a change of a key with these prefixes: killed once its events are durable, and never confirmed.
    std::string m_kill_after_event;
    std::string m_hold_confirm;
    // What a start's roll forward found at a key's path before it and moved there, null for nothing, by bucket NUL key.
    std::unordered_map<std::string, std::vector<std::shared_ptr<const object_meta>>, string_hash, string_equal> m_rolled_over;

    // Kept under its bucket, a NUL and its key.
    struct hot_entry
    {
        std::string body;
        object_meta meta;
        std::string head;
        // The index's record of the key, null for another shard's: valid until hot_drop, which every change to that record makes first.
        const object_meta* live;
    };
    // What an entry counts against the budget: its bytes, its name, the headers rendered for it and, with no body, its metadata.
    static uint64_t held_bytes(std::string_view id, const hot_entry& e)
    {
        uint64_t n = e.body.size() + id.size() + e.head.size();
        if (!e.body.empty())
            return n;
        n += sizeof(hot_entry) + e.meta.content_type.size();
        for (const auto& [name, value] : e.meta.extra)
            n += name.size() + value.size();
        return n;
    }
    void hot_insert(const std::string& id, const object_meta& read, std::string_view body, const object_meta* live);
    void hot_drop(std::string_view bucket, std::string_view key);
    void hot_drop_bucket(std::string_view bucket);
    const std::string& hot_id(std::string_view bucket, std::string_view key);
    // What keep_open holds: no ring op ever names these descriptors, which are lent out as copies.
    struct kept_file
    {
        int         fd{-1};
        uint64_t    data_off{0};
        object_meta meta;
    };
    std::unordered_map<std::string, kept_file, string_hash, string_equal> m_kept;
    // Where another shard's record was read, kept as a hot copy of it is (held from its owner, dropped by its
    // invalidate): the next read is one pread of the file, with no question to the owner and no open.
    struct foreign_loc
    {
        std::weak_ptr<seg_file> file;
        uint64_t pos{0};
        uint32_t len{0};
    };
    std::unordered_map<std::string, foreign_loc, string_hash, string_equal> m_foreign_at;
    // A copy read under a place whose hold is still on its way, kept when that hold's answer comes.
    struct loc_wait
    {
        bool        copy{false};
        uint64_t    epoch{0};
        object_meta read;
        std::string body;
    };
    // The keys whose place this shard asked its owner to hold, so a copy read meanwhile asks nothing of its own.
    std::unordered_map<std::string, loc_wait, string_hash, string_equal> m_loc_asked;
    static constexpr size_t foreign_at_max = 1u << 20;
    // How long a file of another shard's log is read before its owner is asked again, so a compaction's old file goes.
    static constexpr uint64_t seg_file_ms = 10000;
    // Whether the owner of `id` holds this shard as a holder of the key, so a copy of it needs no new hold.
    bool held_foreign(const std::string& id);
    // `held` when the owner's answer that named the place already holds this shard for it.
    void loc_put_foreign(std::string_view bucket, std::string_view key, uint64_t epoch, const object_meta& read,
                         const std::shared_ptr<seg_file>& f, uint64_t pos, uint32_t len, bool held);
    // Whether a read of another shard's key that began at `epoch` saw no drop of it or of its bucket since.
    bool loc_fresh(std::string_view bucket, std::string_view key, uint64_t epoch);
    // A bound on the descriptors this holds, as the server's and the FastCGI proxy's.
    static constexpr size_t kept_max = 256;
    void kept_drop(std::string_view bucket, std::string_view key);
    void kept_drop_bucket(std::string_view bucket);
    void kept_clear();
    socketley::util::lru_index<hot_entry> m_hot;
    uint64_t    m_hot_bytes{0};
    uint64_t    m_hot_budget{32ull << 20};
    std::string m_hot_scratch;
    // The keys dropped last, so a read can ask whether its own was among those that arrived while it ran.
    static constexpr size_t drop_ring_size = 64;
    void hot_note_drop(uint64_t id_hash);
    // Whether a read of another shard's key that began at `epoch` may still be kept: no drop of it or of its bucket since.
    bool hot_foreign_fresh(std::string_view bucket, std::string_view key, uint64_t epoch);
    uint64_t m_drop_epoch{0};
    // The epoch of a read that keeps no place of another shard's key, which no drop epoch ever reaches.
    static constexpr uint64_t unkept_epoch = UINT64_MAX;
    uint64_t m_drop_ring[drop_ring_size]{};
    uint64_t m_reserved{0};
    // Buckets with CORS rules, with lifecycle rules and with a policy.
    uint32_t m_cors_buckets{0};
    uint32_t m_logging_buckets{0};
    uint32_t m_acl_buckets{0};
    uint32_t m_lifecycle_buckets{0};
    uint32_t m_policy_buckets{0};
    // Buckets with a document in doubt.
    uint32_t m_doubt_buckets{0};
    static const char* doc_file(bucket_doc kind);
    // The one place a bucket's document is parsed and taken up, an empty one removing it; false with `why` when it
    // does not parse, and a policy that does not then refuses everything but its own operations.
    bool take_doc(bucket& b, bucket_doc kind, std::string_view xml, std::string* why = nullptr);
    void set_doubt(bucket& b, bucket_doc kind, uint64_t seq);
    void clear_doubt(bucket& b, bucket_doc kind);
    // Reads a document of `kind` as shard 0 decided it into `xml`; false while it is undecided or cannot be read.
    static bool read_decided_doc(int dir_fd, bucket_doc kind, std::string& xml);
    bool settle_bucket(bucket& b);
    bool versioning_settled(bucket& b);
    store_totals m_totals;
    // Set false when the store goes away, so a callback still in the ring finds out.
    std::shared_ptr<bool> m_alive;
    uint32_t m_inflight{0};
    // Renames left with their slot written and neither made nor undone, which only a start that reads the headers
    // settles: a stop with any leaves no clean marker.
    uint32_t m_unsettled_moves{0};
    uint32_t m_puts_active{0};
    bool     m_clean_start{false};
    // A journal write or sync failed, so a stop is not a clean one.
    bool     m_journal_lost{false};
    // A sync of pool/ or of an object directory failed, so a stop is not a clean one.
    bool     m_sync_lost{false};
    // Descriptors held by every bucket's pool.
    uint32_t m_pool_fds{0};

    // The thread --fsync interval syncs the store's filesystem on, and the rounds it made and failed.
    std::thread             m_syncer;
    std::mutex              m_syncer_mx;
    std::condition_variable m_syncer_cv;
    bool                    m_syncer_stop{false};
    std::atomic<uint64_t>   m_syncfs_rounds{0};
    std::atomic<uint64_t>   m_syncfs_failed{0};
    void start_syncer();
    void stop_syncer();
};

}   // namespace socketley::storage
