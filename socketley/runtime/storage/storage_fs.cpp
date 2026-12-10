// The file layer's boundary answered by the storage runtime: fs::backing over the object store, its users and its
// policies, and the SMB port the file layer serves through.
//
// A file protocol's user is judged as S3 judges the same request: a share is a bucket the user may list, a stat or a
// read is a GetObject with the object's own grants, a listing is a ListBucket of the folder, a write a PutObject,
// a removal a DeleteObject. The user an SMB client names is an access key, and its secret is the password, as the
// WebDAV drive signs in.
#include "storage_fs.h"
#include "../../shared/util/string_fill.h"
#include "../../shared/net/bind_address.h"

#include <algorithm>
#include <cerrno>
#include <charconv>
#include <dirent.h>
#include <ctime>
#include <cstring>
#include <array>
#include <map>
#include <utility>

#include <arpa/inet.h>
#include <fcntl.h>
#include <linux/falloc.h>
#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <netinet/in.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>

#include "drive_parts.h"
#include "storage_instance.h"
#include "storage_run.h"
#include "smb/smb_listener.h"
#include "ftp/ftp_listener.h"
#include "../../shared/net/dns_feed.h"
#include "nfs/nfs_listener.h"
#include "../idp/idp_kerberos.h"
#include "../../shared/persist/read_file.h"
#include "../../shared/persist/replaced_file.h"
#include "../../shared/util/wall_clock.h"
#include "../../shared/net/mdns.h"
#include "../../shared/net/wsd.h"
#include "../../shared/crypto/mac.h"
#include "../../shared/crypto/ntlm.h"
#include "../../shared/util/hex.h"
#include "../../shared/util/random_id.h"
#include "../idp/idp_run.h"
#include "../../shared/storage/fs_locks.h"
#include "../../shared/storage/fs_names.h"
#include "../../shared/util/byte_codec.h"
#include "../../shared/util/crc.h"
#include "../../shared/util/logging.h"
#include "../../shared/crypto/md5_mb.h"

namespace socketley::storage
{

namespace
{

// What a staging copies and a commit streams at a time.
constexpr uint32_t chunk = 1u << 20;
// Below this, an object of one part keeps no parts/ file of its digests (write_part_digests).
constexpr uint64_t small_without_digests = 1u << 20;

fs::fs_err err_of(st s)
{
    switch (s)
    {
        case st::ok:                  return fs::fs_err::ok;
        case st::no_such_key:
        case st::no_such_bucket:
        case st::no_such_version:
        case st::delete_marker:       return fs::fs_err::not_found;
        case st::precondition_failed: return fs::fs_err::exists;
        case st::storage_full:        return fs::fs_err::no_space;
        case st::quota_exceeded:      return fs::fs_err::quota;
        case st::key_too_long:        return fs::fs_err::too_long;
        case st::invalid_key_name:    return fs::fs_err::name_invalid;
        case st::locked:              return fs::fs_err::access;
        case st::busy:
        case st::unavailable:         return fs::fs_err::busy;
        case st::not_supported:       return fs::fs_err::not_supported;
        default:                      return fs::fs_err::io;
    }
}

// The address of the "a.b.c.d:port" or "[v6]:port" a connection names its peer by.
bool sockaddr_of(const std::string& text, sockaddr_storage& ss)
{
    ss = {};
    if (!text.empty() && text.front() == '[')
    {
        const size_t end = text.find(']');
        auto* a = reinterpret_cast<sockaddr_in6*>(&ss);
        a->sin6_family = AF_INET6;
        return end != std::string::npos && ::inet_pton(AF_INET6, text.substr(1, end - 1).c_str(), &a->sin6_addr) == 1;
    }
    auto* a = reinterpret_cast<sockaddr_in*>(&ss);
    a->sin_family = AF_INET;
    return ::inet_pton(AF_INET, text.substr(0, text.find(':')).c_str(), &a->sin_addr) == 1;
}

// The client's address as a policy compares it, from the "a.b.c.d:port" or "[v6]:port" a connection names it by.
bool ip_of(const std::string& text, client_ip& out)
{
    sockaddr_storage ss{};
    if (!text.empty() && text.front() == '[')
    {
        const size_t end = text.find(']');
        auto* a = reinterpret_cast<sockaddr_in6*>(&ss);
        a->sin6_family = AF_INET6;
        if (end == std::string::npos || ::inet_pton(AF_INET6, text.substr(1, end - 1).c_str(), &a->sin6_addr) != 1)
            return false;
    }
    else
    {
        auto* a = reinterpret_cast<sockaddr_in*>(&ss);
        a->sin_family = AF_INET;
        if (::inet_pton(AF_INET, text.substr(0, text.find(':')).c_str(), &a->sin_addr) != 1)
            return false;
    }
    out = client_ip_from(reinterpret_cast<const sockaddr*>(&ss));
    return true;
}

// A folder's or an implicit name's id, as a file's before the file layer records one (8.2.1).
uint64_t id_of(std::string_view bucket, std::string_view key)
{
    return default_file_id(bucket, key);
}

fs::node file_node(std::string_view bucket, std::string_view key, const object_meta& m)
{
    fs::node n;
    n.err      = fs::fs_err::ok;
    n.size     = m.size;
    // The ms and the ns past them, floored: a time before 1970 is as many ms before and a positive part.
    uint8_t sub = 0;
    n.mtime_ms = fs::ms_of_filetime_floor(shown_mtime_ft(m, &sub), &n.mtime_sub_ns);
    n.mtime_sub_ns += sub;
    n.version_ms = m.mtime_ms;
    n.etag     = m.etag();
    n.file_id  = file_id_of(m, bucket, key);
    n.generation = file_generation(m);
    if (decoded_header::fs_fields fs; fs_fields_of(m, fs))
    {
        n.has_attrs   = fs.has_attrs;
        n.attrs       = fs.attrs;
        n.created_ft  = fs.created_ft;
        n.accessed_ft = fs.accessed_ft;
        n.changed_ft  = fs.changed_ft;
        n.times_set   = fs.times_set;
        for (const auto& [name, data] : fs.streams)
            if (name == header_stream_afp && data.size() >= 48)
                n.finder = data.substr(16, 32);
        n.link = fs.link;
        n.has_posix = fs.has_posix;
        n.mode = fs.mode;
        n.uid = fs.uid;
        n.gid = fs.gid;
    }
    return n;
}

}   // namespace

// ─── Staging ────────────────────────────────────────────────────────────────

// What a server-side copy reads from: pieces of files, each descriptor duplicated for the copy (which closes it), zeros
// where it is -1; and for an object whose parts' digests are kept, those digests and the object's size, so a part the
// copy fills whole from the same place of a part of it is not hashed again. `still` says, once the copy is done, whether
// the source is still the version the digests are of.
struct copy_view
{
    struct piece
    {
        int      fd;
        uint64_t at;     // offset in the source's bytes
        uint64_t from;   // offset in the descriptor's file
        uint64_t len;
    };
    std::vector<piece> pieces;
    std::shared_ptr<const std::vector<part_digest>> digests;
    uint64_t size{0};
    std::function<bool()> still;

    void close_all()
    {
        for (piece& p : pieces)
            if (p.fd >= 0)
                ::close(std::exchange(p.fd, -1));
    }
};

class storage_handle;

class storage_staging final : public fs::staging, public std::enable_shared_from_this<storage_staging>
{
public:
    // `hdr` the room an object header takes at the file's front, the bytes behind it, so the commit makes this file
    // the object; 0 for a bucket that encrypts, whose object is written anew from these bytes. `versioned` a bucket
    // whose old version keeps bytes of its own, so no commit writes over them.
    storage_staging(storage_run& run, std::string bucket, std::string key, int fd, std::string tmp, uint64_t hdr,
                    object_meta base, bool versioned)
        : m_run(run), m_bucket(std::move(bucket)), m_key(std::move(key)), m_fd(fd), m_tmp(std::move(tmp)), m_hdr(hdr),
          m_base(std::move(base)), m_lane(run.m_hash.next_lane()), m_md5_lane(run.m_hash.next_lane())
    {
        m_versioned = versioned;
        m_started_ms = static_cast<int64_t>(run.m_store.now_ms());
        if (m_hdr && ::ftruncate(m_fd, static_cast<off_t>(m_hdr)) < 0)
            m_stream_ok = false;
    }
    ~storage_staging() override
    {
        *m_alive = false;
        upload_over();
        charge(0);
        // Bytes made durable and no version made of them: the store makes it, before anyone reads the key.
        if (m_dfd >= 0)
            m_run.m_loop.close_fd(m_dfd);
        if (!m_dname.empty())
            m_run.m_store.durable_orphan(m_bucket, m_key);
        if (m_fd >= 0)
            m_run.m_loop.close_fd(m_fd);
        if (m_under >= 0)
            m_run.m_loop.close_fd(m_under);
        for (const int fd : m_close_after_reads)
            m_run.m_loop.close_fd(fd);
        if (!m_dropped)
            m_run.m_store.drop_tmp(m_bucket, m_tmp);
        // The journals go once what the last of them wrote into the object is durable; until then they are what a
        // start applies. A descriptor of the object's own, as this staging's is closed below.
        if (!m_jnames[0].empty() || !m_jnames[1].empty())
            if (const int td = m_run.m_store.tmp_dir_fd(m_bucket); td >= 0)
            {
                const int obj = m_apply_unsynced && m_under >= 0 ? ::fcntl(m_under, F_DUPFD_CLOEXEC, 0) : -1;
                const bool owed = m_apply_unsynced;
                // Where this staging let go of its descriptor of the object, the object's file by its name.
                const int dir = obj < 0 && owed ? m_run.m_store.bucket_dir_fd(m_bucket) : -1;
                const std::string rel = "data/" + object_rel_path(m_key);
                std::string names[2] = {m_jnames[0], m_jnames[1]};
                m_run.m_hash.submit(m_lane, [td, obj, owed, names, dir, rel]()
                {
                    const int fd = obj >= 0 ? obj : dir >= 0 ? ::openat(dir, rel.c_str(), O_RDONLY | O_CLOEXEC) : -1;
                    const bool synced = !owed || (fd >= 0 && ::fdatasync(fd) == 0);
                    if (fd >= 0)
                        ::close(fd);
                    if (synced)
                        for (const std::string& n : names)
                            if (!n.empty() && ::unlinkat(td, n.c_str(), 0) != 0) {}
                }, []() {});
            }
        if (const auto it = m_run.m_live_stagings.find(m_bucket + '\0' + m_key);
            it != m_run.m_live_stagings.end() && it->second.expired())
            m_run.m_live_stagings.erase(it);
    }

    uint64_t size() const override { return m_size; }
    void time_moved() override { m_client_mtime_set = false; }
    void time_is(int64_t ft, uint8_t sub) override { take_mtime(ft, sub); }
    void attr_changed() override { m_changed_ft = fs::filetime_of_ms_sub(static_cast<int64_t>(m_run.m_store.now_ms())); }
    bool ctime_ft(int64_t& ft) const override
    {
        ft = m_changed_ft;
        return m_changed_ft != 0;
    }
    bool mtime_ft(int64_t& ft, uint8_t& sub) const override
    {
        if (m_client_mtime_set)
        {
            ft = m_client_mtime_ft;
            sub = m_client_mtime_sub;
            return true;
        }
        if (!m_written_ns)
            return false;
        ft = fs::filetime_of_ns(m_written_ns);
        sub = static_cast<uint8_t>(m_written_ns - (ft - fs::filetime_1970) * 100);
        return true;
    }
    bool mtime_ns(int64_t& ns) const override
    {
        if (m_client_mtime_set)
            ns = fs::ns_of_filetime_held(m_client_mtime_ft) + m_client_mtime_sub;
        else if (m_written_ns)
            ns = m_written_ns;
        else
            return false;
        return true;
    }

private:
    // show_open()'s entry: the size it has as the drives see it, and gone once an object is there or the file is not.
    void upload_grew()
    {
        if (m_shown_open)
            m_run.m_store.update_upload(m_bucket, m_key, m_size, static_cast<int64_t>(m_run.m_store.now_ms()));
    }
    void upload_over()
    {
        if (std::exchange(m_shown_open, false))
            m_run.m_store.end_upload(m_bucket, m_key);
    }
    bool m_shown_open{false};

public:
    // Its file renamed to `to` by another open (storage_backing::move): its commits, its place in the run's table of
    // stagings and the entry it shows go with the new name, so the bytes it holds land there and not under the old
    // name, which a commit would make again (xfstests generic/001: the copy renamed over .last was the empty file of
    // its CREATE, and the old name came back with the bytes).
    void rekey(const std::string& to)
    {
        if (to == m_key)
            return;
        if (const auto it = m_run.m_live_stagings.find(m_bucket + '\0' + m_key); it != m_run.m_live_stagings.end())
        {
            auto wp = it->second;
            m_run.m_live_stagings.erase(it);
            m_run.m_live_stagings[m_bucket + '\0' + to] = std::move(wp);
        }
        const bool shown = m_shown_open;
        upload_over();
        m_key = to;
        if (shown)
        {
            object_meta m = m_base;
            m.size = m_size;
            m.mtime_ms = static_cast<int64_t>(m_run.m_store.now_ms());
            m_run.m_store.begin_upload(m_bucket, m_key, m);
            m_shown_open = true;
        }
    }

private:

public:
    void set_writer(std::string user) { m_writer = std::move(user); }
    // Who opened it through which share, whom the audit names for its commits and whose `worm` holds them.
    // Whether the key had a file when this staging began, for the audit.
    void set_existed(bool e) { m_existed = e; }
    // The file this staging writes is the one `below` is, its id and generation kept through the commit, or a new one
    // where none is there: an id of its own, never its name's -- a file made again under a name, or under one another
    // file was renamed from, is another file than the one before, which a handle of that one must not reach (8.2.1).
    void take_identity(const object_meta* below)
    {
        std::pair<uint64_t, int64_t> told{0, 0};
        if (const auto it = m_run.m_new_ids.find(m_bucket + '\0' + m_key); it != m_run.m_new_ids.end())
        {
            told = it->second;
            m_run.m_new_ids.erase(it);
        }
        if (below)
        {
            set_file_id(m_base, file_id_of(*below, m_bucket, m_key), file_generation(*below));
            return;
        }
        set_file_id(m_base, told.first ? told.first : random_u64(), 1);
        // The creation time the CREATE answered, not the commit's moment a millisecond on (smbtorture
        // smb2.streams.attributes2, "btime was updated").
        if (told.first && told.second)
        {
            decoded_header::fs_fields fs;
            if (!m_under_fs.empty() && !decode_fs_part(m_under_fs, fs))
                return;
            if (!(fs.times_set & fs::time_created))
            {
                fs.created_ft = told.second;
                fs.times_set |= fs::time_created;
                take_fs(fs);
            }
        }
    }
    // The size of the object an open to overwrite replaces, which it never reads.
    void set_replaced(uint64_t n) { m_replaced_size = n; }
    void set_share(const fs::who& w, const fs::share& s)
    {
        m_who = w;
        m_share = std::make_unique<fs::share>(s);
    }

    // The size of what the key held before this file's next commit: its last commit's, the object below it, or the one
    // an open to overwrite replaces.
    uint64_t prior_size() const
    {
        return m_committed_once ? m_committed_meta.size : m_under_meta.mtime_ms ? m_under_meta.size : m_replaced_size;
    }

    // The largest the file may grow: the store's bound, or the share's max_file below it.
    uint64_t largest() const
    {
        const uint64_t store = m_run.m_store.options().max_object_bytes;
        return m_share && m_share->max_file ? std::min(store, m_share->max_file) : store;
    }

    // A file this open made, seen by the drives from now on with no object yet (object_store::begin_upload) -- where
    // a commit of it empty made one, with its staging, rename, journal record and audit line.
    void show_open(std::function<void(fs::fs_err)> cb) override
    {
        object_meta m = m_base;
        m.size = m_size;
        m.mtime_ms = static_cast<int64_t>(m_run.m_store.now_ms());
        m_run.m_store.begin_upload(m_bucket, m_key, m);
        m_shown_open = true;
        cb(fs::fs_err::ok);
    }

    // A commit made the object `key` (the file's, or a conflict copy's): this staging's last commit from now on, which
    // its next commit asks the key still to be (conflicted()) -- every way a commit is made records it here, so none
    // can leave the one before standing and take its own commit for another client's (494f0431e to 47ef3b709: the
    // commit in place did, and every save after it went beside the file as a conflict copy). `meta` as the store
    // keeps it; `parts` the digests of its parts, null where this staging did not take them (a commit streamed as a
    // put), whose next commit hashes again. Then its events, the audit's line, `worm`'s hold.
    void committed(const std::string& key, const object_meta& meta,
                   std::shared_ptr<std::vector<part_digest>> parts = nullptr, uint64_t part = 0)
    {
        // What the key held before this commit, for the share's quota, taken before this commit is recorded.
        const uint64_t before = prior_size();
        const bool existed = m_existed || m_committed_once;
        m_committed_meta = meta;
        m_committed_parts = std::move(parts);
        m_committed_part = part;
        upload_over();
        if (m_share && m_share->quota_bytes)
            m_run.share_used_add(*m_share, static_cast<int64_t>(meta.size) - static_cast<int64_t>(before));
        // A file made at its CREATE is committed empty at once, so it is there for everyone; the commit after it on
        // this staging is its first save, and the empty version is no one's: it goes, where no window folds it
        // (summarize() does under one).
        if (m_versioned && key == m_key)
        {
            const std::string made(version_id_of(meta));
            const bool folded = m_versions_ms > 0 && !m_writer.empty();
            if (!m_empty_made.empty() && !made.empty() && made != m_empty_made && !folded)
                m_run.m_store.remove_version(m_bucket, m_key, m_empty_made, [](remove_result) {});
            m_empty_made = !existed && meta.size == 0 ? made : std::string();
        }
        m_committed_once = true;
        m_run.notify_put(m_bucket, key, meta);
        if (!m_share)
            return;
        m_run.worm_hold(*m_share, key, meta);
        if (m_share->audit == 0)
            return;
        fs::audit_record ar;
        ar.action = existed ? "write" : "create";
        ar.share = m_share->name;
        ar.bucket = m_bucket;
        ar.key = key;
        ar.detail = std::to_string(meta.size);
        m_run.audit(m_who, std::move(ar));
    }

    void zero(uint64_t off, uint64_t len, std::function<void(fs::fs_err)> cb) override
    {
        m_folder_told = false;
        if (m_failing)
        {
            cb(fs::fs_err::io);
            return;
        }
        if (held())
        {
            m_held.push_back([this, off, len, cb = std::move(cb)]() mutable { zero(off, len, cb); });
            renew_if_consumed();
            return;
        }
        // Never past the size: a hole is no growth.
        const uint64_t end = off < m_size ? off + std::min(len, m_size - off) : off;
        if (off >= end)
        {
            cb(fs::fs_err::ok);
            return;
        }
        auto self = shared_from_this();
        m_dirty = true;
        // The range is this file's now (a hole in it), whatever lay below it in the object.
        written_range(off, end);
        const uint64_t first_part = off / drive_part_bytes, last_part = (end - 1) / drive_part_bytes;
        for (uint64_t p = first_part; p <= last_part; ++p)
        {
            part_track& t = m_parts[p];
            ++t.writes;
            ++t.gen;
            t.copy_bad = true;
        }
        ++m_writes_out;
        if (!m_run.m_io.fallocate(m_fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, m_hdr + off, end - off,
                                  [this, self, first_part, last_part, cb](int64_t r)
            {
                if (!*m_alive)
                    return;
                parts_written(first_part, last_part, true);
                written_one();
                cb(r == 0 ? fs::fs_err::ok : r == -EOPNOTSUPP ? fs::fs_err::not_supported
                   : r == -ENOSPC ? fs::fs_err::no_space : fs::fs_err::io);
            }))
        {
            parts_written(first_part, last_part, true);
            written_one();
            cb(fs::fs_err::io);
        }
    }

    void allocated(uint64_t off, uint64_t len,
                   std::function<void(fs::fs_err, std::vector<std::pair<uint64_t, uint64_t>>)> cb) override
    {
        // Piece by piece as a read takes them: what was written from this file, what lies below from the object's,
        // past both a hole; never all of it for a file whose staging lies over an object (xfstests generic/255 and
        // 316 over cifs, whose FLUSH commits before the punch: every range read as allocated).
        std::vector<std::pair<uint64_t, uint64_t>> out;
        const uint64_t end = off < m_size ? off + std::min(len, m_size - off) : off;
        // The object's file is the owner's while a commit writes into it: the question waits as a read does.
        if (m_lent)
        {
            m_reads_held.push_back([this, off, len, cb = std::move(cb)]() mutable { allocated(off, len, std::move(cb)); });
            return;
        }
        for (const piece& pc : pieces_of(off, end))
        {
            if (pc.fd < 0)
                continue;
            std::vector<std::pair<uint64_t, uint64_t>> got;
            if (!data_ranges(pc.fd, pc.from - pc.at, pc.from, pc.from + pc.len, got))
            {
                cb(fs::fs_err::not_supported, {});
                return;
            }
            for (const auto& [a, n] : got)
                if (!out.empty() && out.back().first + out.back().second == a)
                    out.back().second += n;
                else
                    out.emplace_back(a, n);
        }
        cb(fs::fs_err::ok, std::move(out));
    }
    void set_versions(int64_t ms) { m_versions_ms = ms; }

    // `versions`: the version this commit made replaces the one before it when the same writer made that one, through
    // the file layer on this shard, within the window -- a file saved every minute keeps one version per stretch.
    void summarize()
    {
        version_query q;
        q.prefix = m_key;
        q.max_keys = 2;
        const std::string id = m_bucket + '\0' + m_key;
        storage_run* run = &m_run;
        const std::string bucket = m_bucket, key = m_key, writer = m_writer;
        const int64_t window = m_versions_ms;
        m_run.node().list_versions(m_bucket, q, [run, id, bucket, key, writer, window](st s, version_page p)
        {
            if (s != st::ok || p.items.empty() || p.items[0].key != key || is_delete_marker(p.items[0].meta))
                return;
            const int64_t now = static_cast<int64_t>(run->m_store.now_ms());
            auto& known = run->m_drive_versions;
            const auto it = known.find(id);
            if (it != known.end() && p.items.size() > 1 && p.items[1].key == key && it->second.writer == writer &&
                it->second.version == version_id_of(p.items[1].meta) && now - it->second.at_ms < window)
                run->m_store.remove_version(bucket, key, it->second.version, [](remove_result) {});
            // The window runs from the first commit of the stretch, so a file saved forever still gets a version per
            // window.
            const int64_t since = it != known.end() && it->second.writer == writer && now - it->second.at_ms < window
                                      ? it->second.at_ms : now;
            if (known.size() > 100000)
                known.clear();
            known[id] = {writer, std::string(version_id_of(p.items[0].meta)), since};
        });
    }
    // The modify time a client set on the key while this staging is open: its commits write it, not now.
    void take_mtime(int64_t ft, uint8_t sub)
    {
        m_client_mtime_ft = ft;
        m_client_mtime_sub = sub;
        m_client_mtime_set = true;
    }
    // Times set on the key while this staging is open, those `t` has, into the fs part its commit writes.
    void take_times(const fs::time_set& t)
    {
        decoded_header::fs_fields fs;
        if (!m_under_fs.empty() && !decode_fs_part(m_under_fs, fs))
            return;
        apply_time_set(fs, t);
        take_fs(fs);
    }
    // The fs part (times, attributes) set on the key while this staging is open: its commit writes these, not the ones
    // it began with.
    void take_fs(const decoded_header::fs_fields& fs)
    {
        m_under_fs = encode_fs_part(fs);
        set_fs_extra(m_base, fs);
    }
    // A file with no creation time kept is given the time it has shown so far, its object's modify time, before the
    // first write through a drive moves that one: the creation time stays (smbtorture smb2.streams.attributes2, "btime
    // was updated").
    static void born(decoded_header::fs_fields& fs, const object_meta& m)
    {
        if (fs.times_set & fs::time_created)
            return;
        fs.created_ft = static_cast<int64_t>(shown_mtime_ft(m, nullptr));
        fs.times_set |= fs::time_created;
    }
    // The fs part its commit would write now.
    decoded_header::fs_fields fs_now() const
    {
        decoded_header::fs_fields fs;
        if (!m_under_fs.empty() && !decode_fs_part(m_under_fs, fs))
            fs = {};
        return fs;
    }
    // A user metadata entry (an extended attribute) set on a file with no object yet: its commit writes it. False past
    // S3's bound on them, as a change of an object's is.
    bool take_user_meta(const std::string& name, const std::string* value)
    {
        const std::string full = "x-amz-meta-" + name;
        object_meta m = m_base;
        erase_if(m.extra, [&full](const auto& e) { return e.first == full; });
        if (value)
            m.extra.emplace_back(full, *value);
        if (user_meta_bytes(m) > max_user_meta_bytes)
            return false;
        m_base = std::move(m);
        return true;
    }
    // The key's object as it was committed, which a reader of the key reads from the object itself.
    bool settled() const override { return m_consumed && !m_landing; }
    bool bytes_settled() const override { return settled() || (m_committed_once && !m_dirty && !m_landing && !m_lent); }
    // Whether `now`, the key's object, is another's write over what this staging last committed (an S3 PUT): the
    // file is that one's from then on, its size, times and attributes too.
    bool overtaken_by(const object_meta& now) const
    {
        return m_committed_once && !m_dirty && !m_landing && !same_version(now, m_committed_meta);
    }

    // Whether `fd` is the file this staging reads the key's committed bytes from: its own once a commit made it the
    // object, the object below it after a commit in place.
    bool holds_file_of(int fd) const
    {
        const int mine = m_consumed ? m_fd : m_under;
        struct stat a{}, b{};
        return mine >= 0 && fd >= 0 && ::fstat(mine, &a) == 0 && ::fstat(fd, &b) == 0 && a.st_ino == b.st_ino &&
               a.st_dev == b.st_dev;
    }

    void write(uint64_t off, std::string_view data, std::function<void(fs::fs_err)> cb) override
    {
        auto copy = std::make_shared<std::string>(data);
        const std::string_view v(*copy);
        write_kept(off, v, std::move(copy), std::move(cb));
    }

    void write_kept(uint64_t off, std::string_view data, std::shared_ptr<const void> keep,
                    std::function<void(fs::fs_err)> cb) override
    {
        m_folder_told = false;
        if (m_failing)
        {
            cb(fs::fs_err::io);
            return;
        }
        // Nothing past the largest object, which every offset below is then safe to add to (audit R12-H2), nor past
        // the share's max_file.
        if (const uint64_t max = largest(); off > max || data.size() > max - off)
        {
            cb(fs::fs_err::too_large);
            return;
        }
        m_written_ns = static_cast<int64_t>(m_run.m_store.now_ms()) * 1000000;
        // The file being committed, or the object now, takes no write: it waits, for a staging made anew after.
        if (held())
        {
            m_held.push_back([this, off, data, keep, cb = std::move(cb)]() mutable { write_kept(off, data, keep, cb); });
            renew_if_consumed();
            return;
        }
        // Each I/O holds the staging until it completes: another open reads through a staging it does not own, and
        // its owner may close meanwhile.
        auto self = shared_from_this();
        const uint64_t end = off + data.size();
        if (!charge(std::max(m_size, end)))
        {
            cb(fs::fs_err::no_space);
            return;
        }
        m_dirty = true;
        written_range(off, end);
        // Every part the write reaches has one more in flight and a new content: it is hashed from the file once its
        // writes are on it.
        const uint64_t first_part = off / drive_part_bytes, last_part = end ? (end - 1) / drive_part_bytes : 0;
        for (uint64_t p = first_part; p <= last_part && end > off; ++p)
        {
            part_track& t = m_parts[p];
            ++t.writes;
            ++t.gen;
            t.copy_bad = true;
        }
        ++m_writes_out;
        if (!m_run.m_io.pwrite(m_fd, data.data(), static_cast<uint32_t>(data.size()), m_hdr + off,
            [this, self, keep, n = data.size(), end, first_part, last_part, off, cb](int64_t r)
            {
                if (!*m_alive)
                    return;
                // The size first: the last write's part may be hashed as this one counts it done.
                const bool whole = r == static_cast<int64_t>(n);
                if (whole)
                {
                    m_size = std::max(m_size, end);
                    upload_grew();
                }
                else
                    m_stream_ok = false, m_torn = true;
                parts_written(first_part, last_part, end > off);
                written_one();
                if (!whole)
                {
                    cb(r == -ENOSPC || r == -EDQUOT ? fs::fs_err::no_space : fs::fs_err::io);
                    return;
                }
                cb(fs::fs_err::ok);
            }))
        {
            parts_written(first_part, last_part, end > off);
            written_one();
            m_stream_ok = false;
            m_torn = true;
            cb(fs::fs_err::io);
        }
    }

    // A write's parts have one write fewer in flight; one with none left may be whole on the file.
    void parts_written(uint64_t first, uint64_t last, bool any)
    {
        for (uint64_t p = first; any && p <= last; ++p)
            if (const auto it = m_parts.find(p); it != m_parts.end() && it->second.writes != 0 && --it->second.writes == 0)
                part_ready(p);
    }

    // Where a copy of file ranges runs (copy_file_range, a clone, or the bytes through a thread where neither works):
    // the runtime's thread for blocking calls, never a lane of the digest threads; those only where it has none.
    hash_pool& copier()
    {
        if (hash_pool* p = m_run.blocking_pool())
            return *p;
        return m_run.m_hash;
    }

    // Defined after storage_handle, whose file it copies from.
    void copy_from(std::shared_ptr<fs::handle> src, uint64_t from, uint64_t len, uint64_t off,
                   std::function<void(fs::fs_err)> cb) override;

    // [off, off + len) of this file's bytes as a copy reads them (copy_view), clipped to its size; false while its file
    // is lent to a commit, which a copy does not wait out but leaves to the copy through memory.
    bool copy_pieces(uint64_t off, uint64_t len, copy_view& v) const
    {
        if (m_lent || off >= m_size)
            return false;
        for (const piece& pc : pieces_of(off, off + std::min(len, m_size - off)))
        {
            int fd = -1;
            if (pc.fd >= 0 && (fd = ::fcntl(pc.fd, F_DUPFD_CLOEXEC, 0)) < 0)
            {
                v.close_all();
                return false;
            }
            v.pieces.push_back({fd, pc.at, pc.from, pc.len});
        }
        return true;
    }

    // ─── Bytes not stored as they are (sealed, packed, in a tier) ───────────
    // Whether the drive can give the plaintext of `m`: not an SSE-C object, whose key only its client holds.
    static bool decodable(const object_meta& m) { return !is_encrypted(m) || sse_mode_of(m) != sse_mode::c; }

    // A reader of the plaintext [off, off + n) of `m` at `data_off` in `fd` (the caller keeps it open), or of its tier.
    static std::shared_ptr<body_reader> decoder(storage_run& run, int fd, uint64_t data_off, const object_meta& m,
                                                uint64_t off, uint64_t n)
    {
        if (is_tiered(m))
            return run.m_tier.reader(m, off, n);
        sse_key key{};
        const bool sealed = is_encrypted(m);
        if (sealed)
        {
            s3_error err;
            if (!decodable(m) || !run.sse_data_key(m, std::nullopt, key, err))
                return nullptr;
        }
        return body_reader::make(run.m_io, &run.m_hash, run.m_store.alive_token(), fd, data_off, m,
                                 sealed ? &key : nullptr, off, n);
    }

    // Bytes [off, off + len) of `m` as its plaintext into `dst`: how the drive reads an object whose file is not its
    // bytes. `fd` is taken, closed once the read is over; access for SSE-C, io for a body that does not open.
    static void read_decoded(storage_run& run, int fd, uint64_t data_off, const object_meta& m, uint64_t off,
                             uint32_t len, char* dst, std::function<void(fs::fs_err, uint32_t)> cb)
    {
        storage_run* rp = &run;
        const auto release = [rp, fd]()
        {
            if (fd >= 0)
                rp->m_loop.close_fd(fd);
        };
        if (!decodable(m))
        {
            release();
            cb(fs::fs_err::access, 0);
            return;
        }
        if (off >= m.size)
        {
            release();
            cb(fs::fs_err::ok, 0);
            return;
        }
        const uint64_t n = std::min<uint64_t>(len, m.size - off);
        auto rd = decoder(run, fd, data_off, m, off, n);
        if (!rd)
        {
            release();
            cb(fs::fs_err::io, 0);
            return;
        }
        auto got = std::make_shared<uint64_t>(0);
        auto pull = std::make_shared<std::function<void()>>();
        std::weak_ptr<std::function<void()>> wpull = pull;
        *pull = [rd, dst, got, n, release, cb, wpull]()
        {
            auto self = wpull.lock();
            rd->next([rd, dst, got, n, release, cb, self](bool ok, std::string_view plain)
            {
                if (!ok || plain.empty() || *got >= n)
                {
                    release();
                    cb(ok ? fs::fs_err::ok : fs::fs_err::io, ok ? static_cast<uint32_t>(*got) : 0);
                    return;
                }
                const size_t take = static_cast<size_t>(std::min<uint64_t>(plain.size(), n - *got));
                std::memcpy(dst + *got, plain.data(), take);
                *got += take;
                if (self)
                    (*self)();
            });
        };
        (*pull)();
    }

    // The plaintext of `m` written into this staging's file behind its header room, a window at a time, as the bytes
    // it is read over: a staging of an object stored packed, in a tier, or sealed in a bucket that seals every object
    // (whose commit seals again). `fd` is taken.
    void load_decoded(int fd, uint64_t data_off, const object_meta& m, std::function<void(fs::fs_err)> cb)
    {
        auto rd = decoder(m_run, fd, data_off, m, 0, m.size);
        storage_run* rp = &m_run;
        const auto release = [rp, fd]()
        {
            if (fd >= 0)
                rp->m_loop.close_fd(fd);
        };
        if (!rd || ::ftruncate(m_fd, static_cast<off_t>(m_hdr + m.size)) < 0)
        {
            release();
            cb(rd ? fs::fs_err::io : decodable(m) ? fs::fs_err::io : fs::fs_err::access);
            return;
        }
        auto self = shared_from_this();
        auto at = std::make_shared<uint64_t>(0);
        auto pull = std::make_shared<std::function<void()>>();
        std::weak_ptr<std::function<void()>> wpull = pull;
        *pull = [this, self, rd, at, release, cb, wpull, m]()
        {
            auto again = wpull.lock();
            rd->next([this, self, rd, at, release, cb, again, m](bool ok, std::string_view plain)
            {
                if (!*m_alive)
                {
                    release();
                    return;
                }
                if (!ok || plain.empty())
                {
                    release();
                    if (!ok || *at != m.size)
                    {
                        cb(fs::fs_err::io);
                        return;
                    }
                    // A file of its own now: every byte of it is the object's as read, none of it changed yet.
                    m_decoded = true;
                    m_size = m.size;
                    if (m.size)
                        written_range(0, m.size);
                    cb(fs::fs_err::ok);
                    return;
                }
                auto buf = std::make_shared<std::string>(plain);
                const uint64_t off = *at;
                *at += buf->size();
                if (!m_run.m_io.pwrite(m_fd, buf->data(), static_cast<uint32_t>(buf->size()), m_hdr + off,
                    [this, self, buf, release, cb, again](int64_t r)
                    {
                        if (!*m_alive)
                            return;
                        if (r != static_cast<int64_t>(buf->size()))
                        {
                            release();
                            cb(r == -ENOSPC || r == -EDQUOT ? fs::fs_err::no_space : fs::fs_err::io);
                            return;
                        }
                        if (again)
                            (*again)();
                    }))
                {
                    release();
                    cb(fs::fs_err::io);
                }
            });
        };
        (*pull)();
    }

    // The copy itself, once the source's pieces are in hand: accounted as a write (its range written, its parts one
    // more in flight, the size), made on the staging's hash lane by copy_file_range, which clones on a file system that
    // shares extents and copies in the kernel elsewhere, the bytes through the thread only where it fails.
    void run_copy(std::shared_ptr<copy_view> v, uint64_t from, uint64_t len, uint64_t off,
                  std::function<void(fs::fs_err)> cb)
    {
        if (m_failing)
        {
            v->close_all();
            cb(fs::fs_err::io);
            return;
        }
        if (held())
        {
            m_held.push_back([this, v, from, len, off, cb = std::move(cb)]() mutable
            {
                run_copy(std::move(v), from, len, off, std::move(cb));
            });
            renew_if_consumed();
            return;
        }
        auto self = shared_from_this();
        const uint64_t end = off + len;
        if (!charge(std::max(m_size, end)))
        {
            v->close_all();
            cb(fs::fs_err::no_space);
            return;
        }
        m_dirty = true;
        written_range(off, end);
        const uint64_t first_part = off / drive_part_bytes, last_part = (end - 1) / drive_part_bytes;
        for (uint64_t p = first_part; p <= last_part; ++p)
        {
            part_track& t = m_parts[p];
            ++t.writes;
            ++t.gen;
        }
        ++m_writes_out;
        auto failed = std::make_shared<int>(0);
        const int dst = m_fd;
        const uint64_t base = m_hdr + off;
        copier().submit(m_lane, [v, failed, dst, base, from]()
        {
            // The source's holes, and zeros past what the file below it held, as ranges of no blocks where the file
            // system can.
            for (const copy_view::piece& pc : v->pieces)
            {
                const uint64_t out = base + (pc.at - from);
                *failed = pc.fd < 0 ? zero_keeping_holes(dst, out, pc.len)
                                    : copy_keeping_holes(pc.fd, pc.from, dst, out, pc.len);
                if (*failed)
                    break;
            }
            v->close_all();
        }, [this, self, v, failed, from, off, end, first_part, last_part, cb]()
        {
            if (!*m_alive)
                return;
            const bool ok = *failed == 0;
            if (ok)
            {
                m_size = std::max(m_size, end);
                upload_grew();
                copied_parts(*v, from, off, end);
            }
            else
                m_stream_ok = false, m_torn = true;
            parts_written(first_part, last_part, true);
            written_one();
            cb(ok ? fs::fs_err::ok
                  : *failed == ENOSPC || *failed == EDQUOT ? fs::fs_err::no_space : fs::fs_err::io);
        });
    }

    // The parts a copy put bytes in: each counted towards taking, as they are, the digests of the source's part whose
    // bytes it holds at the same place, while every byte of it comes so from that one part, of the length it has here;
    // a copy from anywhere else, or any other write, and the part is hashed from the file as any other.
    void copied_parts(const copy_view& v, uint64_t from, uint64_t off, uint64_t end)
    {
        const bool known = v.digests && v.still && v.still();
        for (uint64_t p = off / drive_part_bytes; p <= (end - 1) / drive_part_bytes; ++p)
        {
            const auto it = m_parts.find(p);
            if (it == m_parts.end())
                continue;
            part_track& t = it->second;
            const uint64_t a = std::max(off, p * drive_part_bytes), b = std::min(end, (p + 1) * drive_part_bytes);
            const uint64_t s = from + (a - off), q = s / drive_part_bytes;
            if (!known || s % drive_part_bytes != a % drive_part_bytes || q >= v.digests->size())
            {
                t.copy_bad = true;
                continue;
            }
            const part_digest& d = (*v.digests)[static_cast<size_t>(q)];
            const uint64_t qlen = std::min<uint64_t>(drive_part_bytes, v.size - q * drive_part_bytes);
            if (t.copy_set && (t.copied != d || t.copied_len != qlen))
                t.copy_bad = true;
            t.copy_set = true;
            t.copied = d;
            t.copied_len = qlen;
            t.copied_bytes += b - a;
        }
    }


    void truncate(uint64_t n, std::function<void(fs::fs_err)> cb) override
    {
        if (m_failing)
        {
            cb(fs::fs_err::io);
            return;
        }
        m_written_ns = static_cast<int64_t>(m_run.m_store.now_ms()) * 1000000;
        if (n > largest())
        {
            cb(fs::fs_err::too_large);
            return;
        }
        if (held())
        {
            // A staging made anew for a truncation needs no bytes past it.
            if (m_consumed && !m_renewing && n < m_size)
                m_size = n;
            m_held.push_back([this, n, cb = std::move(cb)]() mutable { truncate(n, cb); });
            renew_if_consumed();
            return;
        }
        if (!charge(n))
        {
            cb(fs::fs_err::no_space);
            return;
        }
        // A metadata change of a file of the bucket's tmp/, which no client's bytes wait behind.
        if (::ftruncate(m_fd, static_cast<off_t>(m_hdr + n)) < 0)
        {
            cb(errno == ENOSPC ? fs::fs_err::no_space : fs::fs_err::io);
            return;
        }
        // A part cut short loses what was hashed of it, and one past the end goes.
        ++m_write_seq;
        if (m_tail && n < m_tail->start + m_tail->len)
            m_tail.reset();
        for (auto it = m_parts.begin(); it != m_parts.end();)
        {
            const uint64_t start = it->first * drive_part_bytes;
            if (start >= n && it->second.writes == 0)
                it = m_parts.erase(it);
            else
            {
                if (start + drive_part_bytes > n)
                {
                    ++it->second.gen;
                    it->second.copy_bad = true;
                }
                ++it;
            }
        }
        m_size = n;
        upload_grew();
        m_dirty = true;
        // Bytes of the object cut off are not the file's again: only a whole file it is written into can say so.
        if (m_under >= 0 && n < m_under_size)
            m_shrunk = true;
        // What lies past the new end is no longer the object's to give, nor what was written there.
        m_under_size = std::min(m_under_size, n);
        for (auto it = m_written.lower_bound(n); it != m_written.end();)
            it = m_written.erase(it);
        if (auto it = m_written.lower_bound(n); it != m_written.begin() && std::prev(it)->second > n)
            std::prev(it)->second = n;
        cb(fs::fs_err::ok);
    }

    void read(uint64_t off, uint32_t len, std::function<void(fs::fs_err, std::string)> cb) override
    {
        auto buf = std::make_shared<std::string>();
        socketley::string_room(*buf, len);
        read_into(off, len, buf->data(), [buf, cb = std::move(cb)](fs::fs_err e, uint32_t got)
        {
            buf->resize(e == fs::fs_err::ok ? got : 0);
            cb(e, std::move(*buf));
        });
    }

    void read_into(uint64_t off, uint32_t len, char* dst, std::function<void(fs::fs_err, uint32_t)> cb) override
    {
        // The object's file is the owner's alone while a commit writes into it: a read waits for it, and then reads it.
        if (m_lent)
        {
            m_reads_held.push_back([this, off, len, dst, cb = std::move(cb)]() mutable
            {
                read_into(off, len, dst, std::move(cb));
            });
            return;
        }
        if (off >= m_size)
        {
            cb(fs::fs_err::ok, 0);
            return;
        }
        const uint32_t n = static_cast<uint32_t>(std::min<uint64_t>(len, m_size - off));
        auto self = shared_from_this();
        // What was written comes from this file, the rest from the object below it, and past both, zeros. The pieces
        // do not overlap, so they land in the buffer in any order.
        std::vector<piece> pieces;
        for (const piece& pc : pieces_of(off, off + n))
        {
            if (pc.fd >= 0)
                pieces.push_back(pc);
            else
                std::memset(dst + (pc.at - off), 0, static_cast<size_t>(pc.len));
        }
        if (pieces.empty())
        {
            cb(fs::fs_err::ok, n);
            return;
        }
        ++m_reads_out;
        auto left = std::make_shared<size_t>(pieces.size());
        auto failed = std::make_shared<bool>(false);
        const auto one = [this, self, n, cb, left, failed]()
        {
            if (--*left != 0)
                return;
            read_done();
            cb(*failed ? fs::fs_err::io : fs::fs_err::ok, *failed ? 0 : n);
        };
        for (const piece& pc : pieces)
            if (!m_run.m_io.pread(pc.fd, dst + (pc.at - off), static_cast<uint32_t>(pc.len), pc.from,
                [self, failed, one](int64_t r)
                {
                    if (!*self->m_alive)
                        return;
                    *failed = *failed || r < 0;
                    one();
                }))
            {
                *failed = true;
                one();
            }
    }

    // The staged bytes made the key's object: this file itself, its header written into the room before them, or for
    // a bucket that encrypts a put streamed from them, as a client's PUT of the same bytes would be stored.
    void commit_visible(std::function<void(fs::fs_err)> cb) override
    {
        m_relaxed_pending = true;
        commit(std::move(cb));
    }

    // The bytes written since the last call made durable in this staging's durable journal, synced once: no digest, no
    // version (N3: an NFS COMMIT hashed its whole 8 MiB part again). Only where the store can make the version before
    // anyone else reads or opens the key (one shard), over a plain object written in place, grown and not shrunk, and
    // while the journal is under its bound; anything else commits.
    void make_durable(std::function<void(fs::fs_err)> cb) override
    {
        if (!m_run.m_store.durable_defers() || m_under < 0 || !m_hdr || m_versioned || m_shrunk || m_consumed || m_pump ||
            m_committing || m_renewing || m_doff > durable_bound || m_size < m_under_size)
        {
            commit(std::move(cb));
            return;
        }
        if (m_since_durable.empty() && m_size == m_durable_size && !m_dname.empty())
        {
            cb(fs::fs_err::ok);
            return;
        }
        // Writes wait while their ranges are taken, as for a commit.
        m_committing = true;
        auto self = shared_from_this();
        auto ranges = std::make_shared<std::vector<std::pair<uint64_t, uint64_t>>>();
        for (const auto& [a, b] : m_since_durable)
            if (a < m_size)
                ranges->push_back({a, std::min(b, m_size)});
        const uint64_t size = m_size;
        const bool fresh = m_dname.empty();
        auto go = [this, self, cb, ranges, size, fresh](int jfd, std::string jname) mutable
        {
            if (!*m_alive)
            {
                if (fresh && jfd >= 0)
                    ::close(jfd);
                return;
            }
            const int tmpdir = m_run.m_store.tmp_dir_fd(m_bucket);
            struct stat st{};
            if ((fresh && (jfd < 0 || ::fstat(m_under, &st) != 0)) || tmpdir < 0)
            {
                if (fresh && jfd >= 0)
                {
                    ::close(jfd);
                    m_run.m_store.drop_tmp(m_bucket, jname);
                }
                m_committing = false;
                commit(std::move(cb));
                return;
            }
            std::string head;
            if (fresh)
            {
                m_dfd = jfd;
                m_dname = jname;
                m_doff = 0;
                head = encode_durable_head(m_key, static_cast<uint64_t>(st.st_ino), static_cast<uint64_t>(st.st_dev),
                                           m_under_off, m_under_meta);
                // The name is this staging's from here; the store's count of tmp/ names in flight lets go of it.
                m_run.m_store.drop_tmp(m_bucket, {});
            }
            auto ok = std::make_shared<bool>(false);
            auto end = std::make_shared<uint64_t>(m_doff);
            const int dfd = m_dfd, src = m_fd;
            const uint64_t hdr = m_hdr;
            const bool grew = size != m_durable_size;
            m_run.m_hash.submit(m_lane, [=]()
            {
                uint64_t at = *end;
                const auto put = [&](const std::string& s)
                {
                    size_t done = 0;
                    while (done < s.size())
                    {
                        const ssize_t w = ::pwrite(dfd, s.data() + done, s.size() - done, static_cast<off_t>(at));
                        if (w <= 0)
                            return false;
                        done += static_cast<size_t>(w);
                        at += static_cast<uint64_t>(w);
                    }
                    return true;
                };
                bool good = head.empty() || put(head);
                std::string buf;
                for (auto [a, b] : *ranges)
                    while (good && a < b)
                    {
                        const size_t n = static_cast<size_t>(std::min<uint64_t>(b - a, 1u << 20));
                        buf.resize(n);
                        good = ::pread(src, buf.data(), n, static_cast<off_t>(hdr + a)) == static_cast<ssize_t>(n) &&
                               put(encode_durable_record('W', a, buf));
                        a += n;
                    }
                if (good && grew)
                    good = put(encode_durable_record('S', size, {}));
                *ok = good && ::fdatasync(dfd) == 0 && (!fresh || ::fsync(tmpdir) == 0);
                *end = at;
            }, [this, self, cb, ok, end, size, fresh]() mutable
            {
                if (!*m_alive)
                    return;
                m_committing = false;
                if (!*ok)
                {
                    // A record cut short ends the journal where it is read; the version is made now instead.
                    commit(std::move(cb));
                    return;
                }
                m_doff = *end;
                m_since_durable.clear();
                m_durable_size = size;
                ++m_run.m_c.drive_durable_journaled;
                if (fresh)
                {
                    std::weak_ptr<storage_staging> weak = std::static_pointer_cast<storage_staging>(self);
                    m_run.m_store.durable_mark(m_bucket, m_key, m_dname, [weak](std::function<void()> done)
                    {
                        if (auto s = weak.lock())
                            s->commit([done](fs::fs_err) { done(); });
                        else
                            done();
                    });
                }
                auto queued = std::move(m_queued);
                m_queued.clear();
                auto held = std::move(m_held);
                m_held.clear();
                for (auto& h : held)
                    h();
                answered(std::move(cb), fs::fs_err::ok, std::move(queued));
            });
        };
        if (fresh)
            m_run.m_store.open_durable_journal(m_bucket, m_key, std::move(go));
        else
            go(m_dfd, m_dname);
    }

    // A version was committed: the durable journal is not needed, the store told so.
    void retire_durable()
    {
        m_since_durable.clear();
        m_durable_size = m_size;
        if (m_dname.empty())
            return;
        if (m_dfd >= 0)
        {
            m_run.m_loop.close_fd(m_dfd);
            m_dfd = -1;
        }
        if (const int td = m_run.m_store.tmp_dir_fd(m_bucket); td >= 0 && ::unlinkat(td, m_dname.c_str(), 0) != 0) {}
        m_dname.clear();
        m_doff = 0;
        m_run.m_store.durable_unmark(m_bucket, m_key);
    }

    void commit(std::function<void(fs::fs_err)> cb) override
    {
        // Asked by commit_visible() for this commit alone: a later one syncs.
        const bool relaxed = std::exchange(m_relaxed_pending, false);
        // A write that failed left its range counted as written and not on the file: committed, the object would
        // have whatever lies there in place of its own bytes, under a write its client was told had failed.
        if (m_torn)
        {
            cb(fs::fs_err::io);
            return;
        }
        // A share's quota: what the file adds, with what its folder holds, may not pass it.
        if (m_share && m_share->quota_bytes && !m_quota_passed && m_size > prior_size())
        {
            const uint64_t grow = m_size - prior_size();
            m_run.share_usage(*m_share, [this, alive = m_alive, grow, relaxed, cb = std::move(cb)](uint64_t used) mutable
            {
                if (!*alive)
                    return;
                if (used + grow > m_share->quota_bytes)
                {
                    ++m_run.m_c.drive_commits_quota;
                    cb(fs::fs_err::quota);
                    return;
                }
                m_quota_passed = true;
                m_relaxed_pending = relaxed;
                commit(std::move(cb));
                m_quota_passed = false;
            });
            return;
        }
        // Committed, the bytes are the object's and counted with the store's; until then this file holds them.
        cb = [alive = m_alive, this, began = std::chrono::steady_clock::now(), cb = std::move(cb)](fs::fs_err e)
        {
            if (*alive)
                m_run.m_c.drive_commit_latency.observe_ns(static_cast<uint64_t>(
                    std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now() - began).count()));
            if (*alive)
                ++(e == fs::fs_err::ok         ? m_run.m_c.drive_commits_ok
                   : e == fs::fs_err::no_space ? m_run.m_c.drive_commits_quota
                                               : m_run.m_c.drive_commits_failed);
            if (e == fs::fs_err::ok && *alive)
            {
                retire_durable();
                charge(0);
                if (m_versioned && m_versions_ms > 0 && !m_writer.empty())
                    summarize();
            }
            cb(e);
        };
        // A commit asked for while one runs goes when it is over, with the bytes as they are then; one of a staging
        // that is the object already, with nothing written since, has nothing to do.
        if (m_pump || m_committing || m_renewing)
        {
            m_queued.push_back(std::move(cb));
            return;
        }
        if (m_consumed || ((m_under >= 0 || m_decoded) && !m_dirty))
        {
            // What a relaxed commit made the object is synced now, with nothing new to commit; by the store's group
            // sync where this one is relaxed too (an SMB close of a file made and never written, names_until_flush).
            if (m_unsynced && relaxed)
            {
                m_run.m_store.names_unsynced_now();
                cb(fs::fs_err::ok);
                return;
            }
            if (std::exchange(m_unsynced, false))
            {
                m_run.m_store.sync_object(m_bucket, m_key, [cb](st s) { cb(s == st::ok ? fs::fs_err::ok : fs::fs_err::io); });
                return;
            }
            cb(fs::fs_err::ok);
            return;
        }
        // Any other commit syncs its own file and the folder the relaxed one's name is in.
        m_unsynced = m_unsynced && relaxed;
        if (m_hdr)
        {
            m_relaxed_now = relaxed;
            commit_in_place(std::move(cb));
        }
        else
            start(std::move(cb), relaxed);
    }

    // The commit by streaming the bytes into a put, for a bucket that encrypts its objects or keeps versions, once
    // they are all in this file; `relaxed` for one that commit_visible() asked, which syncs nothing.
    void start(std::function<void(fs::fs_err)> cb, bool relaxed = false)
    {
        auto self = shared_from_this();
        materialize([this, self, cb, relaxed](fs::fs_err e) mutable
        {
            if (e != fs::fs_err::ok)
            {
                cb(e);
                return;
            }
            stream(std::move(cb), relaxed);
        });
    }

    void stream(std::function<void(fs::fs_err)> cb, bool relaxed = false)
    {
        ++m_run.m_c.drive_commits_stream;
        s3_error err;
        // The put is the file again: its id and generation go with it, or its handles were stale after the commit.
        object_meta id;
        for (const auto& e : m_base.extra)
            if (e.first == file_id_extra || e.first == file_gen_extra)
                id.extra.push_back(e);
        auto op = m_run.begin_own_put(m_bucket, m_key, std::move(id), m_size, err, false);
        if (!op)
        {
            cb(fs::fs_err::io);
            return;
        }
        op->set_origin(drive_origin());
        op->set_relaxed(relaxed);
        if (relaxed)
            m_unsynced = true;
        auto pm = std::make_shared<pump>();
        pm->op = std::move(op);
        pm->buf.resize(chunk);
        pm->cb = std::move(cb);
        // The staging lives until its commit is over, whoever lets go of it meanwhile (a connection that closes).
        pm->self = shared_from_this();
        m_pump = pm;
        // The put's callbacks hold the pump weakly, or the pump that owns the put would keep both forever.
        std::weak_ptr<pump> weak = pm;
        auto alive = m_alive;
        pm->op->on_ready([this, alive, weak]()
        {
            if (auto p = weak.lock(); p && *alive)
                step(p);
        });
        pm->op->on_failed([this, alive, weak](st why)
        {
            if (auto p = weak.lock(); p && *alive && !p->done)
                end(p, err_of(why));
        });
        step(pm);
    }

    // A staging made of the object's bytes as they are now, before the first write lands on them, when `may_read` lets
    // them be read, since the handle reads them back.
    void fill(std::function<bool(const object_meta&)> may_read, std::function<void(fs::fs_err)> cb)
    {
        auto alive = m_alive;
        m_run.m_store.open_object(m_bucket, m_key, 0, [this, alive, may_read, cb](open_result o)
        {
            if (!*alive)
            {
                if (o.fd >= 0)
                    ::close(o.fd);
                return;
            }
            if (o.status == st::no_such_key)
            {
                take_identity(nullptr);
                cb(fs::fs_err::ok);
                return;
            }
            if (o.status == st::ok && !may_read(o.meta))
            {
                if (o.fd >= 0)
                    m_run.m_loop.close_fd(o.fd);
                cb(fs::fs_err::access);
                return;
            }
            if (o.status != st::ok)
            {
                if (o.fd >= 0)
                    m_run.m_loop.close_fd(o.fd);
                cb(err_of(o.status));
                return;
            }
            // Bytes not stored as they are: their plaintext copied in first. A sealed one only where the bucket seals
            // every object (m_hdr 0: the commit is a put the bucket seals again); one sealed by its own request in a
            // bucket that does not would be committed open, and is refused.
            if (is_encrypted(o.meta) || is_compressed(o.meta) || is_tiered(o.meta))
            {
                if (is_encrypted(o.meta) && m_hdr != 0)
                {
                    if (o.fd >= 0)
                        m_run.m_loop.close_fd(o.fd);
                    cb(fs::fs_err::not_supported);
                    return;
                }
                m_under_meta = o.meta;
                born(o.fs, o.meta);
                m_under_fs = encode_fs_part(o.fs);
                take_identity(&o.meta);
                set_fs_extra(m_base, o.fs);
                load_decoded(is_tiered(o.meta) ? -1 : o.fd, o.data_off, o.meta, cb);
                if (is_tiered(o.meta) && o.fd >= 0)
                    m_run.m_loop.close_fd(o.fd);
                return;
            }
            // Nothing is copied: the object is what this staging is read over until its commit.
            m_under = o.fd;
            m_under_off = o.data_off;
            m_under_size = o.meta.size;
            m_under_meta = o.meta;
            born(o.fs, o.meta);
            m_under_fs = encode_fs_part(o.fs);
            take_identity(&o.meta);
            set_fs_extra(m_base, o.fs);
            m_prior_known = false;
            m_size = o.meta.size;
            if (::ftruncate(m_fd, static_cast<off_t>(m_hdr + m_size)) < 0)
            {
                cb(fs::fs_err::io);
                return;
            }
            cb(fs::fs_err::ok);
        });
    }

private:
    struct pump
    {
        std::shared_ptr<put_op> op;
        std::string buf;
        uint64_t read{0};
        size_t   fill{0}, at{0};
        bool     reading{false}, finishing{false}, done{false};
        std::function<void(fs::fs_err)> cb;
        std::shared_ptr<storage_staging> self;
    };
    // One part's digests as a batch took them from the file (md5_mb.h), for the content it had then.
    struct part_digest_state
    {
        md5_t    md5{};
        uint64_t crc{0};
        bool     ok{false};
    };
    // A part of a file written through this staging: its writes in flight, a count every write to it and a truncate
    // through it move on, and the digests of the count they were taken at.
    // The digests of the first `len` bytes (whole MD5 blocks) of the part at `start`, as the file has them: what a
    // commit hashed of a short last part, kept while no write reaches them, so a file that grows by writes in order,
    // each one committed (NFS's stable writes), has its last part read on from there rather than again whole.
    struct tail_prefix
    {
        uint64_t part_size{0};
        uint64_t start{0};
        crypto::md5_state md5{};
        uint64_t crc{0};
        uint64_t len{0};
    };
    std::shared_ptr<const tail_prefix> m_tail;
    // Moved on by every change of the bytes, so a prefix hashed while one came is not kept.
    uint64_t m_write_seq{0};
    struct part_track
    {
        uint32_t writes{0};
        uint64_t gen{0};
        uint64_t queued_gen{UINT64_MAX};
        std::shared_ptr<part_digest_state> st;
        uint64_t st_gen{UINT64_MAX};
        uint64_t st_len{0};
        // Bytes copied into it from one part of a source whose digests are known, at the same place (copied_parts):
        // that part's digests and length, how many bytes so far, and whether anything else was written to it.
        part_digest copied{};
        uint64_t copied_len{0};
        uint64_t copied_bytes{0};
        bool     copy_set{false};
        bool     copy_bad{false};
    };

    // A part whose bytes all came by copies from one part of a source, which is `len` bytes long here: its digests are
    // that part's, taken for its content now.
    bool take_copied(part_track& t, uint64_t len)
    {
        if (!t.copy_set || t.copy_bad || t.copied_len != len || t.copied_bytes != len)
            return false;
        auto st = std::make_shared<part_digest_state>();
        st->md5 = t.copied.md5;
        st->crc = t.copied.crc;
        st->ok = true;
        t.st = std::move(st);
        t.st_gen = t.gen;
        t.st_len = len;
        t.queued_gen = t.gen;
        return true;
    }

    // Where some of a staging's bytes are: a descriptor and its offset, or zeros (fd -1).
    struct piece { int fd; uint64_t at; uint64_t from; uint64_t len; };

    // The bytes [off, end) as the file has them: what was written in this file, the rest in the object below it,
    // zeros past both.
    std::vector<piece> pieces_of(uint64_t off, uint64_t end) const
    {
        std::vector<piece> out;
        if (off >= end)
            return out;
        if (m_under < 0)
        {
            out.push_back({m_fd, off, m_hdr + off, end - off});
            return out;
        }
        auto it = m_written.upper_bound(off);
        if (it != m_written.begin() && std::prev(it)->second > off)
            --it;
        uint64_t at = off;
        while (at < end)
        {
            if (it != m_written.end() && it->first <= at)
            {
                const uint64_t to = std::min(end, it->second);
                out.push_back({m_fd, at, m_hdr + at, to - at});
                at = to;
                ++it;
                continue;
            }
            const uint64_t next = it == m_written.end() ? end : std::min(end, it->first);
            if (at < m_under_size)
            {
                const uint64_t to = std::min(next, m_under_size);
                out.push_back({m_under, at, m_under_off + at, to - at});
                at = to;
                continue;
            }
            out.push_back({-1, at, 0, next - at});
            at = next;
        }
        return out;
    }

    void read_done()
    {
        if (--m_reads_out == 0)
            for (const int fd : std::exchange(m_close_after_reads, {}))
                m_run.m_loop.close_fd(fd);
        if (m_reads_out == 0 && m_drained)
        {
            auto d = std::move(m_drained);
            m_drained = nullptr;
            d();
        }
    }
    // `then` once no read of this staging is in flight.
    void drained(std::function<void()> then)
    {
        if (m_reads_out == 0)
            then();
        else
            m_drained = std::move(then);
    }
    void release_reads()
    {
        m_lent = false;
        auto held = std::move(m_reads_held);
        m_reads_held.clear();
        for (auto& h : held)
            h();
    }

    bool held() const { return m_committing || m_consumed || m_renewing; }


    // A descriptor this staging reads through no more, closed once no read in flight may still use it: a read
    // queued on it would fail, or read whatever file is given the number next.
    void let_go(int fd)
    {
        if (fd < 0)
            return;
        if (m_reads_out == 0)
            m_run.m_loop.close_fd(fd);
        else
            m_close_after_reads.push_back(fd);
    }

    // A part's digests are taken from the file, eight parts at a time (md5_mb.h): one MD5 is a chain no core runs
    // faster, eight side by side cost little more than one. A part is taken once every byte of it was written through
    // this file and no write to it is in flight, so the file holds them; the page cache still has them just after the
    // write. Before, each part's MD5 was fed in order as its pieces came, on one lane: frames of a sealed session
    // arrive out of order past any window, and a part left out of order was hashed again, alone, at the commit.
    static constexpr size_t   md5_batch = crypto::md5_lanes;
    static constexpr uint32_t md5_read  = 256u << 10;

    void hash_done_one()
    {
        if (--m_hash_out == 0 && m_writes_out == 0 && !m_hashed_then.empty())
        {
            auto then = std::move(m_hashed_then);
            m_hashed_then.clear();
            for (auto& t : then)
                t();
        }
    }

    // Whether [a, b) was all written through this file.
    bool covered(uint64_t a, uint64_t b) const
    {
        auto it = m_written.upper_bound(a);
        if (it == m_written.begin())
            return false;
        --it;
        return it->first <= a && it->second >= b;
    }

    void part_ready(uint64_t p)
    {
        if (!m_hdr || !m_stream_ok)
            return;
        const auto it = m_parts.find(p);
        if (it == m_parts.end() || it->second.writes != 0 || it->second.queued_gen == it->second.gen ||
            !covered(p * drive_part_bytes, (p + 1) * drive_part_bytes))
            return;
        // Copied whole from a part whose digests are known: nothing to read back.
        if (take_copied(it->second, drive_part_bytes))
            return;
        it->second.queued_gen = it->second.gen;
        m_md5_ready.push_back(p);
        if (m_md5_ready.size() >= md5_batch)
            submit_md5(std::exchange(m_md5_ready, {}), drive_part_bytes);
    }

    // At the commit, with every write on the file: every whole part not taken for its content yet goes, eight at a
    // time, and a last part shorter than the others alone, since a batch is of equal lengths.
    void flush_md5()
    {
        if (!m_hdr || !m_stream_ok || drive_part_size(m_size) != drive_part_bytes)
        {
            m_md5_ready.clear();
            return;
        }
        for (auto& [p, t] : m_parts)
            if (t.writes == 0 && t.queued_gen != t.gen && (p + 1) * drive_part_bytes <= m_size &&
                covered(p * drive_part_bytes, (p + 1) * drive_part_bytes) && !take_copied(t, drive_part_bytes))
            {
                t.queued_gen = t.gen;
                m_md5_ready.push_back(p);
            }
        for (size_t i = 0; i < m_md5_ready.size(); i += md5_batch)
            submit_md5(std::vector<uint64_t>(m_md5_ready.begin() + static_cast<std::ptrdiff_t>(i),
                                             m_md5_ready.begin() + static_cast<std::ptrdiff_t>(
                                                 std::min(m_md5_ready.size(), i + md5_batch))),
                       drive_part_bytes);
        m_md5_ready.clear();
        const uint64_t last = m_size / drive_part_bytes, tail = m_size % drive_part_bytes;
        if (const auto it = m_parts.find(last); tail && it != m_parts.end() && it->second.writes == 0 &&
                                                it->second.queued_gen != it->second.gen &&
                                                covered(last * drive_part_bytes, m_size) &&
                                                !take_copied(it->second, tail))
        {
            it->second.queued_gen = it->second.gen;
            if (tail <= md5_inline_max)
                digest_tail_now(it->second, last, tail);
            else
                submit_md5({last}, tail);
        }
    }

    // A short last part, a small file's whole, is read back and hashed here: less than the hand-off to the pool costs.
    static constexpr uint64_t md5_inline_max = 8u << 10;
    void digest_tail_now(part_track& t, uint64_t p, uint64_t len)
    {
        alignas(64) char buf[md5_inline_max];
        if (::pread(m_fd, buf, len, static_cast<off_t>(m_hdr + p * drive_part_bytes)) != static_cast<ssize_t>(len))
            return;
        const auto* d = reinterpret_cast<const uint8_t*>(buf);
        const size_t tail = len % crypto::md5_block;
        crypto::md5_state ms;
        crypto::md5_blocks(ms, d, len / crypto::md5_block);
        auto st = std::make_shared<part_digest_state>();
        st->md5 = crypto::md5_finish(ms, d + (len - tail), tail);
        st->crc = crc::crc64nvme(buf, len, 0);
        st->ok = true;
        t.st = std::move(st);
        t.st_gen = t.gen;
        t.st_len = len;
    }

    void submit_md5(std::vector<uint64_t> parts, uint64_t len)
    {
        std::vector<std::shared_ptr<part_digest_state>> sts;
        std::vector<uint64_t> gens;
        for (const uint64_t p : parts)
        {
            sts.push_back(std::make_shared<part_digest_state>());
            gens.push_back(m_parts.at(p).gen);
        }
        ++m_hash_out;
        // The descriptor stays open while the batch reads it, as for any read of this staging.
        ++m_reads_out;
        auto self = shared_from_this();
        const int fd = m_fd;
        const uint64_t base = m_hdr;
        m_run.m_hash.submit(m_md5_lane, [fd, base, parts, len, sts]()
        {
            const size_t lanes = parts.size();
            // As large as the reads are, and not cleared: each read fills what it hashes.
            const size_t room = static_cast<size_t>(std::min<uint64_t>(md5_read, len));
            std::vector<std::string> buf(lanes);
            for (std::string& b : buf)
                b.resize_and_overwrite(room, [](char*, size_t k) { return k; });
            std::vector<crypto::md5_state> state(lanes);
            std::vector<uint64_t> crc(lanes, 0);
            std::vector<const uint8_t*> at(lanes);
            uint64_t off = 0;
            uint32_t n = 0;
            while (off < len)
            {
                n = static_cast<uint32_t>(std::min<uint64_t>(md5_read, len - off));
                for (size_t l = 0; l < lanes; ++l)
                {
                    if (::pread(fd, buf[l].data(), n, static_cast<off_t>(base + parts[l] * drive_part_bytes + off)) !=
                        static_cast<ssize_t>(n))
                        return;
                    at[l] = reinterpret_cast<const uint8_t*>(buf[l].data());
                    crc[l] = crc::crc64nvme(buf[l].data(), n, crc[l]);
                }
                crypto::md5_blocks_mb(state.data(), at.data(), lanes, n / crypto::md5_block);
                off += n;
            }
            // Every read but the last is a multiple of 64 bytes, so only the last can end inside a block.
            const size_t tail = n % crypto::md5_block;
            for (size_t l = 0; l < lanes; ++l)
            {
                sts[l]->md5 = crypto::md5_finish(state[l], reinterpret_cast<const uint8_t*>(buf[l].data()) + (n - tail),
                                                 tail);
                sts[l]->crc = crc[l];
                sts[l]->ok = true;
            }
        }, [this, self, parts, gens, sts, len]()
        {
            // Kept only for the content it was taken for: a write since moved the part's count on.
            for (size_t i = 0; i < parts.size(); ++i)
                if (const auto it = m_parts.find(parts[i]); it != m_parts.end() && it->second.gen == gens[i] && sts[i]->ok)
                {
                    it->second.st = sts[i];
                    it->second.st_gen = gens[i];
                    it->second.st_len = len;
                }
            read_done();
            hash_done_one();
        });
    }

    // `then` once every piece fed is in the digests and every write begun is on the file: a sync does not wait for
    // writes submitted before it.
    void hashed(std::function<void()> then)
    {
        // With every write on the file the MD5s that wait for a full batch go now; else when the last write is in.
        if (m_writes_out == 0)
            flush_md5();
        if (m_hash_out == 0 && m_writes_out == 0)
        {
            then();
            return;
        }
        m_hashed_then.push_back(std::move(then));
    }

    void written_one()
    {
        if (--m_writes_out == 0 && !m_hashed_then.empty())
            flush_md5();
        if (m_writes_out == 0 && m_hash_out == 0 && !m_hashed_then.empty())
        {
            auto then = std::move(m_hashed_then);
            m_hashed_then.clear();
            for (auto& t : then)
                t();
        }
    }

    // The digests of one part from where its bytes are, on a thread of the hash pool.
    static bool hash_pieces(const std::vector<piece>& ps, part_digest& d)
    {
        md5_stream m;
        uint64_t crc = 0;
        std::string buf;
        for (const piece& p : ps)
        {
            uint64_t left = p.len, from = p.from;
            while (left > 0)
            {
                const size_t n = static_cast<size_t>(std::min<uint64_t>(left, chunk));
                if (p.fd < 0)
                    buf.assign(n, '\0');
                else
                {
                    buf.resize(n);
                    if (::pread(p.fd, buf.data(), n, static_cast<off_t>(from)) != static_cast<ssize_t>(n))
                        return false;
                }
                m.update(buf.data(), n);
                crc = crc::crc64nvme(buf.data(), n, crc);
                left -= n;
                from += n;
            }
        }
        d.md5 = m.finish();
        d.crc = crc;
        return true;
    }

    // A part's digests from those of its first bytes (whole MD5 blocks) on: the bytes `ps` hold past pre.len hashed
    // after them, and `next` the same for the whole MD5 blocks of the part now, for the commit after.
    static bool hash_pieces_on(const std::vector<piece>& ps, const tail_prefix& pre, part_digest& d, tail_prefix& next)
    {
        uint64_t total = 0;
        for (const piece& p : ps)
            total += p.len;
        crypto::md5_state md5 = pre.md5;
        uint64_t crc = pre.crc, pos = pre.len, skip = pre.len;
        const uint64_t keep = total / crypto::md5_block * crypto::md5_block;
        uint64_t crc_kept = keep == pos ? crc : 0;
        std::array<uint8_t, crypto::md5_block> blk{};
        size_t blen = 0;
        std::string buf;
        for (const piece& p : ps)
        {
            uint64_t left = p.len, from = p.from;
            if (skip >= left)
            {
                skip -= left;
                continue;
            }
            left -= skip;
            from += skip;
            skip = 0;
            while (left > 0)
            {
                const size_t n = static_cast<size_t>(std::min<uint64_t>(left, chunk));
                if (p.fd < 0)
                    buf.assign(n, '\0');
                else
                {
                    buf.resize(n);
                    if (::pread(p.fd, buf.data(), n, static_cast<off_t>(from)) != static_cast<ssize_t>(n))
                        return false;
                }
                const auto* u = reinterpret_cast<const uint8_t*>(buf.data());
                // The CRC as it is at the end of the whole blocks, kept for the next commit.
                if (pos < keep && pos + n >= keep)
                {
                    const size_t cut = static_cast<size_t>(keep - pos);
                    crc_kept = crc::crc64nvme(buf.data(), cut, crc);
                    crc = crc::crc64nvme(buf.data() + cut, n - cut, crc_kept);
                }
                else
                    crc = crc::crc64nvme(buf.data(), n, crc);
                size_t i = 0;
                if (blen)
                {
                    const size_t take = std::min(n, crypto::md5_block - blen);
                    std::memcpy(blk.data() + blen, u, take);
                    blen += take;
                    i = take;
                    if (blen == crypto::md5_block)
                    {
                        crypto::md5_blocks(md5, blk.data(), 1);
                        blen = 0;
                    }
                }
                const size_t whole = (n - i) / crypto::md5_block;
                crypto::md5_blocks(md5, u + i, whole);
                i += whole * crypto::md5_block;
                std::memcpy(blk.data() + blen, u + i, n - i);
                blen += n - i;
                pos += n;
                left -= n;
                from += n;
            }
        }
        if (pos != total)
            return false;
        next.md5 = md5;
        next.crc = crc_kept;
        next.len = keep;
        d.md5 = crypto::md5_finish(md5, blk.data(), blen);
        d.crc = crc;
        return true;
    }

    using digest_done = std::function<void(fs::fs_err, std::shared_ptr<std::vector<part_digest>>, uint64_t)>;

    // The digests of every part of the bytes as they are: those fed in order when every write came in order, else
    // the base's for each part no write since touched (from memory, or from the file kept beside the object), and
    // the rest taken anew.
    void digest(digest_done then)
    {
        const uint64_t part = drive_part_size(m_size);
        // No more than drive_max_parts, whatever the size: drive_part_size keeps it so.
        const uint32_t n = static_cast<uint32_t>(drive_part_count(m_size, part));
        auto out = std::make_shared<std::vector<part_digest>>(n);
        // The parts hashed whole as they were written, from their first byte to their last.
        auto streamed = std::make_shared<std::vector<std::shared_ptr<part_digest_state>>>(n);
        if (m_stream_ok && part == drive_part_bytes)
            for (const auto& [p, t] : m_parts)
                if (p < n && t.st && t.st_gen == t.gen && t.st_len == std::min<uint64_t>(part, m_size - p * part))
                    (*streamed)[static_cast<size_t>(p)] = t.st;
        std::vector<char> touched(n, 1);
        if (m_under >= 0)
        {
            std::fill(touched.begin(), touched.end(), 0);
            for (const auto& [a, b] : m_written)
            {
                if (a >= m_size)
                    break;
                for (uint64_t i = a / part; i <= (std::min(b, m_size) - 1) / part; ++i)
                    touched[static_cast<size_t>(i)] = 1;
            }
        }
        auto pieces = std::make_shared<std::vector<std::vector<piece>>>(n);
        for (uint32_t i = 0; i < n; ++i)
            (*pieces)[i] = pieces_of(uint64_t{i} * part, std::min(m_size, (uint64_t{i} + 1) * part));
        auto prior = std::make_shared<std::vector<part_digest>>(m_prior_known ? m_prior : std::vector<part_digest>{});
        auto prior_part = std::make_shared<uint64_t>(m_prior_known ? m_prior_part : 0);
        const bool load = m_under >= 0 && !m_prior_known;
        const int dirfd = load ? m_run.m_store.bucket_dir_fd(m_bucket) : -1;
        // The object below by its size only: its whole meta is copied for the read of its digests alone.
        const uint64_t under_meta_size = m_under_meta.size;
        const uint64_t usize = m_under_size, size = m_size;
        // The part whose first bytes the last commit hashed is read on from there; the last part, when short, keeps
        // its own for the next commit.
        const uint32_t last = n ? n - 1 : 0;
        const bool tail_ok = m_tail && m_tail->part_size == part && m_tail->start % part == 0 &&
                             m_tail->start / part < n &&
                             m_tail->len <= std::min(size, m_tail->start + part) - m_tail->start;
        const uint32_t resume = tail_ok ? static_cast<uint32_t>(m_tail->start / part) : UINT32_MAX;
        auto pre = tail_ok ? std::make_shared<const tail_prefix>(*m_tail) : nullptr;
        const uint64_t seq = m_write_seq;
        const bool base = m_under >= 0;
        auto loaded = std::make_shared<bool>(false);
        auto good = std::make_shared<bool>(true);
        auto self = shared_from_this();
        // The parts' digests kept beside the object, read first when they are not known; then every part neither
        // streamed nor kept is hashed on a lane of its own, all at once, and the answer comes when the last is done.
        // The answer held once: the steps and each part's hash carry a pointer to it, not copies of what it wraps.
        const auto then_at = std::make_shared<const digest_done>(std::move(then));
        auto hash_rest = [=, this, touched = std::move(touched)]()
        {
            if (!*m_alive)
                return;
            if (load && *loaded)
            {
                m_prior = *prior;
                m_prior_part = *prior_part;
                m_prior_known = true;
            }
            auto left = std::make_shared<uint32_t>(1);
            const auto one_done = [this, self, then_at, out, part, good, left]()
            {
                if (--*left != 0 || !*m_alive)
                    return;
                (*then_at)(*good ? fs::fs_err::ok : fs::fs_err::io, out, part);
            };
            for (uint32_t i = 0; i < n; ++i)
            {
                const uint64_t a = uint64_t{i} * part, b = std::min(size, a + part);
                const bool kept = base && *prior_part == part && i < prior->size() && !touched[i] && b <= usize &&
                                  (b - a == part || under_meta_size == b);
                if (const auto& st = (*streamed)[i])
                    (*out)[i] = {st->md5, st->crc};
                else if (kept)
                    (*out)[i] = (*prior)[i];
                else if (i == resume || (i == last && b - a < part))
                {
                    auto from = i == resume ? pre : std::make_shared<const tail_prefix>(tail_prefix{part, a, {}, 0, 0});
                    auto next = std::make_shared<tail_prefix>(*from);
                    const bool keep = i == last && b - a < part;
                    ++*left;
                    m_run.m_hash.submit(m_lane + i, [pieces, out, good, i, from, next]()
                    {
                        if (!hash_pieces_on((*pieces)[i], *from, (*out)[i], *next))
                            *good = false;
                    }, [this, self, one_done, next, seq, good, keep]()
                    {
                        // Kept while no byte was written since the pieces were taken.
                        if (keep && *m_alive && *good && m_write_seq == seq)
                            m_tail = next;
                        one_done();
                    });
                }
                else
                {
                    ++*left;
                    m_run.m_hash.submit(m_lane + i, [pieces, out, good, i]()
                    {
                        if (!hash_pieces((*pieces)[i], (*out)[i]))
                            *good = false;
                    }, one_done);
                }
            }
            one_done();
        };
        if (!load)
        {
            hash_rest();
            return;
        }
        m_run.m_hash.submit(m_lane, [dirfd, rel = part_digests_rel_path(m_key), under = m_under_meta, prior, prior_part,
                                     loaded]()
        {
            const int fd = ::openat(dirfd, rel.c_str(), O_RDONLY | O_CLOEXEC);
            if (fd >= 0)
            {
                std::string bytes(static_cast<size_t>(drive_max_parts) * 24 + 256, '\0');
                const ssize_t r = ::pread(fd, bytes.data(), bytes.size(), 0);
                ::close(fd);
                if (r > 0)
                {
                    bytes.resize(static_cast<size_t>(r));
                    *loaded = decode_part_digests(bytes, under, *prior_part, *prior);
                }
            }
            if (!*loaded)
                prior->clear();
        }, hash_rest);
    }

    // What the commit writes into the header: the drive's meta, of these parts.
    object_meta drive_meta(const std::vector<part_digest>& parts, uint64_t part) const
    {
        object_meta meta = m_base;
        set_drive_meta(meta, m_size, part, parts);
        // The time of its last write or size change (mtime_ns), which its client saw on the open since, as the object's
        // modify time (Last-Modified), now where it had none; a time its client set on this open stays what it set
        // (as NTFS stops updating a time a handle set); a time of the bytes before is not carried.
        meta.mtime_ms = m_written_ns ? m_written_ns / 1000000 : static_cast<int64_t>(m_run.m_store.now_ms());
        erase_if(meta.extra, [](const auto& e) { return e.first == mtime_extra; });
        if (m_client_mtime_set)
            meta.extra.push_back({std::string(mtime_extra), mtime_meta_value_of_filetime(m_client_mtime_ft, m_client_mtime_sub)});
        return meta;
    }

    // The commit, with nothing copied that is not needed: written in place into the object's file when it is one no
    // other version or reader needs as it is (drive_parts.h), else this file made whole and renamed into place. A
    // crash leaves the old object or this one either way.
    void commit_in_place(std::function<void(fs::fs_err)> cb)
    {
        m_committing = true;
        auto self = shared_from_this();
        // The callback moves from step to step: a copy of it copies every callback it wraps.
        hashed([this, self, cb = std::move(cb)]() mutable
        {
            digest([this, self, cb = std::move(cb)](fs::fs_err e, std::shared_ptr<std::vector<part_digest>> parts,
                                                    uint64_t part) mutable
            {
                if (e != fs::fs_err::ok)
                {
                    end_in_place(std::move(cb), e);
                    return;
                }
                object_meta meta = drive_meta(*parts, part);
                // In place the changed bytes are written twice (journal, file); a whole file copies the others once,
                // so past a third of the file the whole file is the cheaper commit.
                uint64_t changed = 0;
                for (const auto& [a, b] : m_written)
                    if (a < m_size)
                        changed += std::min(b, m_size) - a;
                if (m_under >= 0 && !m_versioned && !m_shrunk && m_size >= m_under_size && changed > 0 &&
                    changed <= m_size / 3)
                    apply_in_place(std::move(meta), std::move(parts), part, std::move(cb));
                else
                {
                    ++(m_under < 0 ? m_run.m_c.drive_rename_nobase : m_run.m_c.drive_rename_rule);
                    rename_commit(std::move(meta), std::move(parts), part, std::move(cb));
                }
            });
        });
    }

    // The commit that makes this file the object: what it did not write copied in from the object below
    // (copy_file_range, which shares the blocks where the file system can), the header written into the room before
    // the bytes, the file synced, and the store's commit, which renames it into place as any put's body.
    void rename_commit(object_meta meta, std::shared_ptr<std::vector<part_digest>> parts, uint64_t part,
                       std::function<void(fs::fs_err)> cb)
    {
        auto self = shared_from_this();
        // The meta and the callback move from step to step, each taken once.
        materialize([this, self, meta = std::move(meta), parts, part, cb = std::move(cb)](fs::fs_err me) mutable
        {
            if (me != fs::fs_err::ok)
            {
                end_in_place(std::move(cb), me);
                return;
            }
            // The key as it is now: another client's version since this staging began from it (an S3 PUT over an open
            // file) is kept, and this one goes beside it as a conflict copy (share_P76 6.4): nothing is lost.
            // Its own key, which a durable journal of this staging may hold: not waited for.
            m_run.m_store.stat_object_own(m_bucket, m_key, [this, self, meta = std::move(meta), parts, part,
                                                            cb = std::move(cb)](st sr, const object_meta& now) mutable
            {
                if (!*m_alive)
                    return;
                const std::string target = conflicted(sr, now) ? conflict_key() : m_key;
                if (target != m_key)
                    ++m_run.m_c.drive_commits_conflict;
                if (target != m_key)
                    LOG_WARN(("storage: \"" + m_key + "\" in bucket " + m_bucket + " changed while " +
                              (m_writer.empty() ? std::string("a drive client") : m_writer) +
                              " had it open; their version is kept as \"" + target + "\"").c_str());
                commit_as(target, std::move(meta), parts, part, std::move(cb));
            });
        });
    }

    // Whether the key, as `sr`/`now` say it is, is no longer what this staging left it or began from: another version
    // than its own last commit (an empty one too: a file emptied at its CREATE is committed so at once), else than its
    // base, or for a file begun without one (new, or opened to be overwritten), one made after it began.
    bool conflicted(st sr, const object_meta& now) const
    {
        if (sr != st::ok || is_delete_marker(now))
            return false;
        if (m_committed_meta.mtime_ms)
            return !same_version(now, m_committed_meta);
        // A base is a version that was read (its time set): an unset one's ETag is the zero MD5's, not empty.
        if (m_under_meta.mtime_ms)
            return !same_version(now, m_under_meta);
        return now.mtime_ms > m_started_ms;
    }

    // "name (conflict <who> <YYYY-MM-DD HH-MM>).ext" beside the key, in UTC.
    std::string conflict_key() const
    {
        const size_t slash = m_key.rfind('/');
        const size_t dot = m_key.rfind('.');
        const size_t cut = dot != std::string::npos && (slash == std::string::npos || dot > slash + 1) ? dot : m_key.size();
        const std::time_t t = static_cast<std::time_t>(m_run.m_store.now_ms() / 1000);
        std::tm tm{};
        ::gmtime_r(&t, &tm);
        char when[32];
        std::strftime(when, sizeof when, "%Y-%m-%d %H-%M", &tm);
        return m_key.substr(0, cut) + " (conflict " + (m_writer.empty() ? std::string("drive") : m_writer) + " " +
               when + ")" + m_key.substr(cut);
    }

    // The commit of this file as the object `target` (its key, or a conflict copy beside it): its header into the room
    // before the bytes, for another key with the name in its slot, the file synced, and the store's commit.
    void commit_as(const std::string& target, object_meta meta, std::shared_ptr<std::vector<part_digest>> parts,
                   uint64_t part, std::function<void(fs::fs_err)> cb)
    {
        // What every step of the commit needs, held once: the steps' callbacks carry it, not copies of it.
        struct as_state
        {
            std::shared_ptr<storage_staging> self;
            object_meta meta;
            std::shared_ptr<std::vector<part_digest>> parts;
            uint64_t part;
            std::function<void(fs::fs_err)> cb;
            std::string target;
            std::string header;
            bool relaxed{false};
            uint32_t len{0};
        };
        {
            bool carried = true;
            std::string header = encode_object_header_carrying(m_key, meta, m_under_fs, carried, m_hdr);
            if (target != m_key && header.size() == m_hdr)
            {
                uint64_t at = 0;
                const std::string slot = encode_rename_slot(decode_object_header(header), target, {}, at);
                if (slot.empty() || at + slot.size() > header.size())
                {
                    end_in_place(std::move(cb), fs::fs_err::conflict);
                    return;
                }
                header.replace(static_cast<size_t>(at), slot.size(), slot);
            }
            // A header that outgrew its room is the copying commit's to make.
            if (header.size() != m_hdr)
            {
                m_committing = false;
                start(std::move(cb));
                return;
            }
            // A commit commit_visible() asked syncs nothing; the next syncs this file's object and its folder.
            const bool relaxed = std::exchange(m_relaxed_now, false);
            // The header's own fields alone, to the 4 KiB they end in: the room behind them (wide slots' 16 KiB) stays
            // the hole the staging file began with, which takes no block until a slot is written into it. A rename
            // slot (a conflict copy) is written with them.
            const uint32_t len = target != m_key ? static_cast<uint32_t>(header.size())
                                 : static_cast<uint32_t>(std::min<uint64_t>(header.size(), (object_header_meta_end(
                                       header) + object_header_align - 1) / object_header_align *
                                       object_header_align));
            auto x = std::make_shared<as_state>(as_state{shared_from_this(), std::move(meta), std::move(parts), part,
                                                         std::move(cb), target, std::move(header), relaxed, len});
            const auto give = [this](as_state& s, fs::fs_err e) { end_in_place(std::move(s.cb), e); };
            if (!m_run.m_io.pwrite(m_fd, x->header.data(), len, 0, [this, x, give](int64_t w)
                {
                    if (!*m_alive)
                        return;
                    const auto synced = [this, x, give](int64_t r)
                        {
                            if (!*m_alive)
                                return;
                            if (r < 0)
                            {
                                give(*x, fs::fs_err::io);
                                return;
                            }
                            commit_request req;
                            req.bucket   = m_bucket;
                            req.key      = x->target;
                            req.tmp_name = m_tmp;
                            req.meta     = x->meta;
                            req.who      = drive_origin();
                            req.relaxed  = x->relaxed;
                            if (x->relaxed)
                                m_unsynced = true;
                            // The name is the store's from here, whether the commit is made or not; this descriptor
                            // reads the bytes on.
                            m_run.m_store.drop_tmp(m_bucket, {});
                            m_dropped = true;
                            m_consumed = true;
                            m_dirty = false;
                            // Until the owner has the object indexed, its bytes are read from here: a stat would
                            // still name the version before.
                            m_landing = true;
                            m_run.m_store.commit(std::move(req), [this, x, give](put_result pr)
                            {
                                if (!*m_alive)
                                    return;
                                m_landing = false;
                                if (pr.status == st::ok)
                                {
                                    ++m_run.m_c.drive_commits_rename;
                                    // As the store keeps it, which a stat of the key gives back to compare.
                                    committed(x->target, pr.meta.mtime_ms ? pr.meta : x->meta, x->parts, x->part);
                                    if (x->target == m_key)
                                        write_part_digests(x->meta, x->part, x->parts);
                                }
                                give(*x, err_of(pr.status));
                            });
                        };
                    if (w != static_cast<int64_t>(x->len))
                    {
                        give(*x, fs::fs_err::io);
                        return;
                    }
                    if (x->relaxed)
                    {
                        synced(0);
                        return;
                    }
                    if (!m_run.m_io.sync(m_fd, true, synced))
                        give(*x, fs::fs_err::io);
                }))
                give(*x, fs::fs_err::io);
        }
    }

    // The commit in place: the ranges written since the base, and the header, into an apply journal in tmp/, synced
    // with its name; the object's file let go of here and by the key's handles on this shard (a link in tmp/ keeps
    // it); then the owner's commit, which writes them into the file while no one else has it open. Any other answer
    // than done or refused is the client's; a refusal (another reader, another version since) is a rename commit.
    void apply_in_place(object_meta meta, std::shared_ptr<std::vector<part_digest>> parts, uint64_t part,
                        std::function<void(fs::fs_err)> cb)
    {
        bool carried = true;
        auto header = std::make_shared<std::string>(
            encode_object_header_carrying(m_key, meta, m_under_fs, carried, m_under_off));
        auto plan = std::make_shared<apply_plan>();
        auto src = std::make_shared<std::vector<uint64_t>>();
        plan->key = m_key;
        plan->from = m_under_meta;
        plan->to = meta;
        plan->file_len = m_under_off + m_size;
        for (const auto& [a, b] : m_written)
        {
            if (a >= m_size)
                break;
            plan->ranges.push_back({m_under_off + a, std::min(b, m_size) - a});
            src->push_back(m_hdr + a);
        }
        plan->ranges.push_back({0, header->size()});
        struct stat st{};
        if (header->size() != m_under_off || plan->ranges.size() > apply_max_ranges || ::fstat(m_under, &st) != 0)
        {
            ++m_run.m_c.drive_rename_shape;
            rename_commit(std::move(meta), parts, part, std::move(cb));
            return;
        }
        plan->ino = static_cast<uint64_t>(st.st_ino);
        plan->dev = static_cast<uint64_t>(st.st_dev);
        auto self = shared_from_this();
        // Reads wait from here; the commit goes on once those in flight are done with the object's file.
        m_lent = true;
        drained([this, self, meta, parts, part, cb, header, plan, src]() mutable
        {
            // This commit's slot; a journal written there before is written again, in place: its name is in tmp/.
            const unsigned slot = m_jslot;
            const bool again = !m_jnames[slot].empty();
            auto opened = [this, self, meta, parts, part, cb, header, plan, src, again, slot](
                int jfd, std::string jname) mutable
            {
                if (!*m_alive)
                {
                    if (jfd >= 0)
                        ::close(jfd);
                    return;
                }
                const int tmpdir = m_run.m_store.tmp_dir_fd(m_bucket);
                if ((jfd < 0 && !again) || tmpdir < 0)
                {
                    if (jfd >= 0)
                    {
                        ::close(jfd);
                        m_run.m_store.drop_tmp(m_bucket, jname);
                    }
                    release_reads();
                    ++m_run.m_c.drive_rename_journal;
                    rename_commit(std::move(meta), parts, part, std::move(cb));
                    return;
                }
                std::string keep = m_run.m_store.tmp_name();
                keep.insert(keep.find('.') + 1, "keep-");
                auto ok = std::make_shared<bool>(false);
                // The journal written and synced on a hash thread, and beside it the object's file synced through
                // the ring where the last commit in place wrote into it unsynced: both are this round's, together.
                struct round
                {
                    int left{1};
                    bool object_ok{true};
                    std::function<void()> then;
                };
                auto rd = std::make_shared<round>();
                const bool owed = m_apply_unsynced;
                const int tmpfd = m_fd, under = m_under;
                // The round's end, once both are in; the callback let go of as it runs, which holds the round.
                const auto joined = [rd]()
                {
                    if (--rd->left != 0 || !rd->then)
                        return;
                    auto then = std::move(rd->then);
                    rd->then = nullptr;
                    then();
                };
                rd->then = [this, self, meta, parts, part, cb, plan, jname, keep, ok, tmpdir, again, slot, rd, owed]() mutable
                {
                    if (!*m_alive)
                        return;
                    // What the last commit in place wrote is durable now, its journal (the other slot) no longer
                    // needed; where that sync failed, the other journal is left to the next start, its name given up.
                    if (owed && rd->object_ok)
                        m_apply_unsynced = false;
                    if (owed && !rd->object_ok)
                    {
                        m_jnames[slot ^ 1u].clear();
                        *ok = false;
                    }
                    if (!*ok)
                    {
                        if (::unlinkat(tmpdir, keep.c_str(), 0) != 0) {}
                        if (again)
                        {
                            if (::unlinkat(tmpdir, jname.c_str(), 0) != 0) {}
                            m_jnames[slot].clear();
                        }
                        else
                            m_run.m_store.drop_tmp(m_bucket, jname);
                        release_reads();
                        if (owed && !rd->object_ok)
                        {
                            end_in_place(cb, fs::fs_err::io);
                            return;
                        }
                        ++m_run.m_c.drive_rename_journal;
                        rename_commit(std::move(meta), parts, part, std::move(cb));
                        return;
                    }
                    // The journal's name is the commit's from here, whatever its answer, and this staging's slot.
                    if (!again)
                        m_run.m_store.drop_tmp(m_bucket, {});
                    m_jnames[slot] = jname;
                    let_go(m_under);
                    m_under = -1;
                    m_run.unpin(m_bucket + '\0' + m_key);
                    commit_request req;
                    req.bucket   = m_bucket;
                    req.key      = m_key;
                    req.tmp_name = jname;
                    req.meta     = meta;
                    req.who      = drive_origin();
                    req.in_place = true;
                    req.base     = m_under_meta;
                    req.base_ino = plan->ino;
                    req.base_dev = plan->dev;
                    // Written into the object and not synced: the journal holds it until the next round syncs it.
                    req.relaxed  = true;
                    m_run.m_store.commit(std::move(req), [this, self, meta, parts, part, cb, keep, tmpdir, slot](
                        put_result pr) mutable
                    {
                        if (!*m_alive)
                            return;
                        // A journal not applied stays for the next start, and the next commit writes the other slot
                        // anew; one applied is the next round's to sync behind.
                        if (pr.status != st::ok)
                            m_jnames[slot].clear();
                        else
                        {
                            m_apply_unsynced = true;
                            m_jslot = slot ^ 1u;
                        }
                        // The file again, through the link, written into or not.
                        m_under = ::openat(tmpdir, keep.c_str(), O_RDONLY | O_CLOEXEC);
                        if (::unlinkat(tmpdir, keep.c_str(), 0) != 0) {}
                        if (m_under < 0)
                        {
                            release_reads();
                            end_in_place(cb, fs::fs_err::io);
                            return;
                        }
                        if (pr.status == st::not_supported)
                        {
                            release_reads();
                            ++m_run.m_c.drive_rename_refused;
                            rename_commit(std::move(meta), parts, part, std::move(cb));
                            return;
                        }
                        if (pr.status == st::ok)
                        {
                            ++m_run.m_c.drive_commits_in_place;
                            applied(pr.meta.mtime_ms ? pr.meta : meta, parts, part);
                        }
                        release_reads();
                        end_in_place(cb, err_of(pr.status));
                    });
                };
                if (owed)
                {
                    ++rd->left;
                    if (!m_run.m_io.sync(under, true, [rd, joined](int64_t r)
                        {
                            rd->object_ok = r >= 0;
                            joined();
                        }))
                    {
                        rd->object_ok = false;
                        --rd->left;
                    }
                }
                m_run.m_hash.submit(m_lane, [=]()
                {
                    // A name made now is synced into tmp/ with the journal; one made before was then.
                    const int fd = again ? ::openat(tmpdir, jname.c_str(), O_WRONLY | O_TRUNC | O_CLOEXEC) : jfd;
                    *ok = fd >= 0 && write_journal(fd, tmpfd, *plan, *src, *header) && ::fdatasync(fd) == 0 &&
                          (again || ::fsync(tmpdir) == 0);
                    if (fd >= 0)
                        ::close(fd);
                    // The object's file outlives this staging's descriptor of it, which it lets go of next.
                    const std::string proc = "/proc/self/fd/" + std::to_string(under);
                    *ok = *ok && ::linkat(AT_FDCWD, proc.c_str(), tmpdir, keep.c_str(), AT_SYMLINK_FOLLOW) == 0;
                }, [joined]() { joined(); });
            };
            if (again)
                opened(-1, m_jnames[slot]);
            else
                m_run.m_store.open_apply_journal(m_bucket, m_key, std::move(opened));
        });
    }

    // A journal: its head, each range's bytes from this file, the header, and the CRC of them all.
    static bool write_journal(int jfd, int tmpfd, const apply_plan& plan, const std::vector<uint64_t>& src,
                              const std::string& header)
    {
        const std::string head = encode_apply_head(plan);
        uint64_t crc = crc::crc64nvme(head.data(), head.size());
        uint64_t at = 0;
        const auto put = [&](const char* p, size_t n)
        {
            while (n > 0)
            {
                const ssize_t w = ::pwrite(jfd, p, n, static_cast<off_t>(at));
                if (w <= 0)
                    return false;
                at += static_cast<uint64_t>(w);
                p += w;
                n -= static_cast<size_t>(w);
            }
            return true;
        };
        if (!put(head.data(), head.size()))
            return false;
        std::string buf;
        for (size_t i = 0; i < src.size(); ++i)
        {
            uint64_t left = plan.ranges[i].len, from = src[i];
            while (left > 0)
            {
                const size_t n = static_cast<size_t>(std::min<uint64_t>(left, chunk));
                buf.resize(n);
                if (::pread(tmpfd, buf.data(), n, static_cast<off_t>(from)) != static_cast<ssize_t>(n))
                    return false;
                crc = crc::crc64nvme(buf.data(), n, crc);
                if (!put(buf.data(), n))
                    return false;
                left -= n;
                from += n;
            }
        }
        crc = crc::crc64nvme(header.data(), header.size(), crc);
        const std::string trailer = encode_apply_trailer(crc);
        return put(header.data(), header.size()) && put(trailer.data(), trailer.size());
    }

    // A commit in place was made: the object's file is the base now, with nothing written over it yet.
    void applied(const object_meta& meta, const std::shared_ptr<std::vector<part_digest>>& parts, uint64_t part)
    {
        m_under_meta = meta;
        m_under_size = m_size;
        m_written.clear();
        m_dirty = false;
        m_prior = *parts;
        m_prior_part = part;
        m_prior_known = true;
        // What this file held is in the object now; its blocks are given back.
        if (::ftruncate(m_fd, static_cast<off_t>(m_hdr)) < 0 || ::ftruncate(m_fd, static_cast<off_t>(m_hdr + m_size)) < 0) {}
        committed(m_key, meta, parts, part);
        write_part_digests(meta, part, parts);
    }

    // The parts' digests of the version committed, kept beside the object for the next staging made over it; a file
    // lost to a crash is taken anew from the bytes.
    void write_part_digests(const object_meta& meta, uint64_t part, const std::shared_ptr<std::vector<part_digest>>& parts)
    {
        const int dirfd = m_run.m_store.bucket_dir_fd(m_bucket);
        // A file of one short part is hashed again whole by the next commit for less than writing this file costs
        // every commit (10,000 small files through SFTP: a hash-pool trip and five calls each). No file is no harm:
        // a reader that finds none hashes, and one left of an older version names that version and is not taken.
        if (dirfd < 0 || meta.parts == 0 || (meta.parts == 1 && meta.size < small_without_digests))
            return;
        auto bytes = std::make_shared<std::string>(encode_part_digests(meta, part, *parts));
        const std::string rel = part_digests_rel_path(m_key);
        const std::string tmp = rel + "." + m_run.m_store.tmp_name();
        auto self = shared_from_this();
        m_run.m_hash.submit(m_lane, [dirfd, bytes, rel, tmp]()
        {
            if (::mkdirat(dirfd, std::string(part_digests_dir).c_str(), 0700) != 0 && errno != EEXIST)
                return;
            const int fd = ::openat(dirfd, tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
            if (fd < 0)
                return;
            const bool whole = ::write(fd, bytes->data(), bytes->size()) == static_cast<ssize_t>(bytes->size());
            ::close(fd);
            if (!whole || ::renameat(dirfd, tmp.c_str(), dirfd, rel.c_str()) != 0)
                if (::unlinkat(dirfd, tmp.c_str(), 0) != 0) {}
        }, [self]() {});
    }

    // Who a commit of this staging is the change of: a drive's, which the key's owner tells shard 0 nothing of, with
    // the directory lease its writers' client holds on the folder (none once two clients wrote it).
    change_origin drive_origin() const
    {
        change_origin o;
        o.drive = true;
        // Its folder's leases told of all it holds already: none broken again (fs_folder_told).
        o.parent_lease = m_folder_told ? std::string(storage_run::fs_folder_told) : m_parent_lease;
        return o;
    }

public:
    // Another opener of the staging: its parent lease kept while every opener names the same one.
    void opened_by(const std::string& parent_lease, bool first)
    {
        if (first)
            m_parent_lease = parent_lease;
        else if (m_parent_lease != parent_lease)
            m_parent_lease.clear();
    }

    void folder_told() override { m_folder_told = true; }

private:
    std::string m_parent_lease;
    // Its folder's directory leases were broken for what it holds, and nothing was written since (folder_told).
    bool m_folder_told{false};

    // A commit in place answered: as the streamed one is, then whatever waited for it.
    void end_in_place(std::function<void(fs::fs_err)> cb, fs::fs_err e)
    {
        m_committing = false;
        auto queued = std::move(m_queued);
        m_queued.clear();
        auto self = shared_from_this();
        auto after = [this, self, cb = std::move(cb), e, queued = std::move(queued)]() mutable
        {
            // Writes that waited go to a staging made anew, which the commits asked meanwhile then wait for, or to
            // this one again after a commit in place.
            if (m_consumed)
                renew_if_consumed();
            else
            {
                auto held = std::move(m_held);
                m_held.clear();
                for (auto& h : held)
                    h();
            }
            answered(std::move(cb), e, std::move(queued));
        };
        if (e == fs::fs_err::ok)
            m_run.repin(m_bucket + '\0' + m_key, std::move(after));
        else
            after();
    }

    // A staging that is the object now, or lost its name in a failed commit, made anew once a write comes: a new file
    // of the bucket's tmp/ holding the same bytes, behind the same room, which the writes that waited then go to.
    void renew_if_consumed()
    {
        if (!m_consumed || m_renewing || m_committing || m_held.empty())
            return;
        m_renewing = true;
        auto self = shared_from_this();
        m_run.m_store.open_tmp(m_bucket, [this, self](int fd, std::string name)
        {
            if (!*m_alive)
                return;
            if (fd < 0 || ::ftruncate(fd, static_cast<off_t>(m_hdr + m_size)) < 0)
            {
                if (fd >= 0)
                {
                    m_run.m_loop.close_fd(fd);
                    m_run.m_store.drop_tmp(m_bucket, name);
                }
                m_renewing = false;
                fail_held();
                return;
            }
            // The committed file is what the new one is read over, nothing of it copied; it is the object's, never
            // written again.
            let_go(m_under);
            m_under = m_fd;
            m_under_off = m_hdr;
            m_under_size = m_size;
            m_under_meta = m_committed_meta;
            m_prior_known = m_committed_parts != nullptr;
            if (m_committed_parts)
                m_prior = *m_committed_parts;
            m_prior_part = m_committed_part;
            // A truncation that waited for this renewal has cut m_size already: the object's file holds bytes past it,
            // which are not the file's again, so no commit writes in place over them (a write past the end would make
            // them the file's hole: fsx in xfstests generic/091 read them back after a FLUSH, a shrink and a write).
            m_shrunk = m_under_size < m_committed_meta.size;
            m_written.clear();
            m_parts.clear();
            m_md5_ready.clear();
            m_stream_ok = true;
            m_torn = false;
            m_fd = fd;
            m_tmp = std::move(name);
            m_dropped = false;
            m_consumed = false;
            m_renewing = false;
            auto held = std::move(m_held);
            m_held.clear();
            for (auto& h : held)
                h();
            auto queued = std::move(m_queued);
            m_queued.clear();
            if (!queued.empty())
                commit([queued = std::move(queued)](fs::fs_err e2)
                {
                    for (const auto& q : queued)
                        q(e2);
                });
        });
    }

    // The writes that waited for a staging made anew, when none could be.
    void fail_held()
    {
        auto held = std::move(m_held);
        m_held.clear();
        // Each one, run against a staging still held, would wait again; they are answered with the error instead.
        m_failing = true;
        for (auto& h : held)
            h();
        m_failing = false;
    }

    // [a, b) into a set of ranges kept merged with the ones beside it.
    static void merge_range(std::map<uint64_t, uint64_t>& m, uint64_t a, uint64_t b)
    {
        auto it = m.upper_bound(a);
        if (it != m.begin() && std::prev(it)->second >= a)
        {
            --it;
            a = it->first;
            b = std::max(b, it->second);
            it = m.erase(it);
        }
        while (it != m.end() && it->first <= b)
        {
            b = std::max(b, it->second);
            it = m.erase(it);
        }
        m.emplace(a, b);
    }

    // A range written through this staging, kept merged with the ones beside it.
    void written_range(uint64_t a, uint64_t b)
    {
        if (a >= b)
            return;
        merge_range(m_since_durable, a, b);
        ++m_write_seq;
        if (m_tail && a < m_tail->start + m_tail->len && b > m_tail->start)
            m_tail.reset();
        auto it = m_written.upper_bound(a);
        if (it != m_written.begin() && std::prev(it)->second >= a)
        {
            --it;
            a = it->first;
            b = std::max(b, it->second);
            it = m_written.erase(it);
        }
        while (it != m_written.end() && it->first <= b)
        {
            b = std::max(b, it->second);
            it = m_written.erase(it);
        }
        m_written.emplace(a, b);
    }

    // The ranges of the object it was made over that were not written through it, copied into this file before its
    // commit, on a thread of the hash pool: copy_file_range, which clones them on a file system that shares extents
    // (xfs, btrfs) and copies them in the kernel elsewhere (ext4). Then it is a file of its own.
    void materialize(std::function<void(fs::fs_err)> then)
    {
        if (m_under < 0)
        {
            then(fs::fs_err::ok);
            return;
        }
        std::vector<std::pair<uint64_t, uint64_t>> gaps;
        const uint64_t limit = std::min(m_size, m_under_size);
        uint64_t at = 0;
        for (const auto& [a, b] : m_written)
        {
            if (a >= limit)
                break;
            if (a > at)
                gaps.emplace_back(at, a);
            at = std::max(at, b);
        }
        if (at < limit)
            gaps.emplace_back(at, limit);
        // Nothing to copy (a new file over the empty object its CREATE made, a file written whole): no thread's turn.
        if (gaps.empty())
        {
            let_go(m_under);
            m_under = -1;
            m_under_size = 0;
            m_written.clear();
            then(fs::fs_err::ok);
            return;
        }
        auto failed = std::make_shared<bool>(false);
        auto self = shared_from_this();
        const int src = m_under, dst = m_fd;
        const uint64_t src_off = m_under_off, dst_off = m_hdr;
        copier().submit(m_lane, [gaps, failed, src, dst, src_off, dst_off]()
        {
            // The object's holes stay holes in the file that becomes it.
            for (const auto& [a, b] : gaps)
                if (copy_keeping_holes(src, src_off + a, dst, dst_off + a, b - a) != 0)
                {
                    *failed = true;
                    return;
                }
        }, [this, self, failed, then = std::move(then)]()
        {
            if (*failed)
            {
                then(fs::fs_err::io);
                return;
            }
            let_go(m_under);
            m_under = -1;
            m_under_size = 0;
            m_written.clear();
            then(fs::fs_err::ok);
        });
    }

    // The commit's answer, once: the pump and the staging's hold on itself let go of before it is given.
    void end(const std::shared_ptr<pump>& p, fs::fs_err e)
    {
        p->done = true;
        auto cb = std::move(p->cb);
        p->cb = nullptr;
        auto self = std::move(p->self);
        m_pump.reset();
        auto queued = std::move(m_queued);
        m_queued.clear();
        // The key's handles on this shard pin what the commit made before it is answered, so a client that renames
        // or removes the key next has its other opens read these bytes and not the ones they were opened on.
        if (e == fs::fs_err::ok)
        {
            m_run.repin(m_bucket + '\0' + m_key, [this, self, cb, e, queued = std::move(queued)]() mutable
            {
                answered(std::move(cb), e, std::move(queued));
            });
            return;
        }
        answered(std::move(cb), e, std::move(queued));
    }

    void answered(std::function<void(fs::fs_err)> cb, fs::fs_err e, std::vector<std::function<void(fs::fs_err)>> queued)
    {
        cb(e);
        if (!queued.empty())
            commit([queued = std::move(queued)](fs::fs_err e2)
            {
                for (const auto& q : queued)
                    q(e2);
            });
    }

    void step(const std::shared_ptr<pump>& p)
    {
        if (p->done || p->reading || p->finishing)
            return;
        if (p->op->failed())
        {
            end(p, err_of(p->op->status()));
            return;
        }
        // What was read goes to the put first, as far as it takes it.
        while (p->at < p->fill)
        {
            const size_t took = p->op->append(p->buf.data() + p->at, p->fill - p->at);
            p->at += took;
            if (took == 0)
                return;
        }
        if (p->read == m_size)
        {
            p->finishing = true;
            auto alive = m_alive;
            std::weak_ptr<pump> weak = p;
            p->op->finish(nullptr, [this, alive, weak](put_result pr)
            {
                auto q = weak.lock();
                if (!q || !*alive || q->done)
                    return;
                if (pr.status == st::ok)
                    committed(m_key, pr.meta);
                end(q, err_of(pr.status));
            });
            return;
        }
        p->reading = true;
        p->fill = p->at = 0;
        const uint32_t n = static_cast<uint32_t>(std::min<uint64_t>(chunk, m_size - p->read));
        auto alive = m_alive;
        if (!m_run.m_io.pread(m_fd, p->buf.data(), n, m_hdr + p->read, [this, alive, p](int64_t r)
            {
                if (!*alive || p->done)
                    return;
                p->reading = false;
                if (r <= 0)
                {
                    p->op->abort();
                    end(p, fs::fs_err::io);
                    return;
                }
                p->read += static_cast<uint64_t>(r);
                p->fill = static_cast<size_t>(r);
                step(p);
            }))
        {
            p->op->abort();
            end(p, fs::fs_err::io);
        }
    }

    storage_run& m_run;
    std::string  m_bucket, m_key;
    int          m_fd{-1};
    std::string  m_tmp;
    // The two apply journals this staging's commits in place write in turn (N2, option b): commit k writes slot k % 2
    // and syncs it beside the object's file, which makes commit k - 1's writes into the object durable -- one round of
    // the log, not a journal's sync and then the object's. The owner writes a journal into the object and syncs nothing;
    // commit k's bytes are then durable as its journal until commit k + 1 (or this staging's end) syncs the object, and
    // a start applies the journals it finds in their order. Slot k % 2 is written over only once commit k - 1 synced
    // what k - 2 wrote. A name is synced into tmp/ when it is made; both go when the staging ends, the object synced.
    std::string  m_jnames[2];
    unsigned     m_jslot{0};
    bool         m_apply_unsynced{false};
    // The durable journal make_durable() appends to (drive_parts.h), its descriptor and length; the ranges written
    // since its last append, and the size it last said. Removed by the next commit of a version; left to the store
    // (durable_orphan) when this staging ends without one.
    std::string  m_dname;
    int          m_dfd{-1};
    uint64_t     m_doff{0};
    std::map<uint64_t, uint64_t> m_since_durable;
    uint64_t     m_durable_size{0};
    // Past this a make_durable() commits a version instead, so a file kept open does not grow a journal without end.
    static constexpr uint64_t durable_bound = 256ull << 20;
    uint64_t     m_size{0};
    // The room before the bytes, and the meta the commit writes into it.
    uint64_t     m_hdr{0};
    object_meta  m_base;
    // Each part written through this file (part_track), and whether every write reached the file to be had.
    std::unordered_map<uint64_t, part_track> m_parts;
    uint32_t     m_lane{0};
    // The lane the MD5 batches go on, and the parts whole and waiting for one.
    uint32_t     m_md5_lane{0};
    std::vector<uint64_t> m_md5_ready;
    bool         m_stream_ok{true};
    // A write of this staging failed part way: its ranges say more than its file holds, and it is not committed.
    bool         m_torn{false};
    uint32_t     m_hash_out{0};
    uint32_t     m_writes_out{0};
    std::vector<std::function<void()>> m_hashed_then;
    // A commit in place under way; the file the object since, its name the store's; one made anew for writes after.
    bool         m_committing{false};
    bool         m_consumed{false};
    // A commit sent to the key's owner and not yet answered.
    bool         m_landing{false};
    bool         m_renewing{false};
    bool         m_dropped{false};
    bool         m_failing{false};
    // The object it is read over (its descriptor, where its bytes begin, how many, the version it is), and the ranges
    // written through it.
    int          m_under{-1};
    uint64_t     m_under_off{0}, m_under_size{0};
    // What this file holds against --max-bytes: the bytes of a size `size` past those it reads from the object
    // (audit R12-H3), reserved or given back to make it so; false, nothing changed, past the bound.
    uint64_t     m_charged{0};
    bool charge(uint64_t size)
    {
        const uint64_t want = size > m_under_size ? size - m_under_size : 0;
        if (want > m_charged && !m_run.m_store.try_hold_bytes(want - m_charged))
            return false;
        if (want < m_charged)
            m_run.m_store.release_bytes(m_charged - want);
        m_charged = want;
        return true;
    }
    object_meta  m_under_meta;
    // The object's plaintext was copied into this file (load_decoded): nothing to commit until a client writes.
    bool         m_decoded{false};
    // Who wrote through it, for a conflict copy's name and its log line, and when it began.
    std::string  m_writer;
    fs::who      m_who;
    std::unique_ptr<fs::share> m_share;
    bool         m_committed_once{false};
    bool         m_existed{false};
    uint64_t     m_replaced_size{0};
    // The version this staging's first commit made of a file it created, empty: removed by the next commit.
    std::string  m_empty_made;
    // A modify time its client set while it was open (ns since 1970, negative before), and whether one was.
    int64_t      m_client_mtime_ft{0};   // a FILETIME, and the ns past its 100
    uint8_t      m_client_mtime_sub{0};
    bool         m_client_mtime_set{false};
    // When its last write or size change was (ns since 1970), 0 before any: the time a stat shows of it (mtime_ns).
    int64_t      m_written_ns{0};
    // When something of it that is no write last changed (attr_changed), a FILETIME, 0 before any.
    int64_t      m_changed_ft{0};
    // The share's quota was looked at for the commit under way.
    bool         m_quota_passed{false};
    // commit_visible() asked the next commit to sync nothing; and one did, which a later commit syncs.
    bool         m_relaxed_pending{false};
    bool         m_unsynced{false};
    // The commit in place (commit_as) under way is a relaxed one.
    bool         m_relaxed_now{false};
    int64_t      m_versions_ms{0};
    int64_t      m_started_ms{0};
    // The file layer's fields of the object below (attributes, times, small streams), which its commit carries.
    std::string  m_under_fs;
    std::map<uint64_t, uint64_t> m_written;
    // The parts' digests of that version, once known, and what the last commit made, which a staging made anew is
    // read over.
    std::vector<part_digest> m_prior;
    uint64_t     m_prior_part{0};
    bool         m_prior_known{false};
    object_meta  m_committed_meta;
    std::shared_ptr<std::vector<part_digest>> m_committed_parts;
    uint64_t     m_committed_part{0};
    // A bucket that keeps versions; bytes written or cut since the last commit; bytes of the object cut off.
    bool         m_versioned{false};
    bool         m_dirty{false};
    bool         m_shrunk{false};
    // The object's file is the owner's while a commit in place writes it: reads wait, those in flight counted.
    bool         m_lent{false};
    uint32_t     m_reads_out{0};
    std::vector<int> m_close_after_reads;
    std::function<void()> m_drained;
    std::vector<std::function<void()>> m_reads_held;
    std::vector<std::function<void()>> m_held;
    // The commit under way, held here so the put waiting for room has an owner, and those asked for meanwhile.
    std::shared_ptr<pump> m_pump;
    std::vector<std::function<void(fs::fs_err)>> m_queued;
    std::shared_ptr<bool> m_alive{std::make_shared<bool>(true)};
};

// ─── Handles ────────────────────────────────────────────────────────────────

// An open's share modes and lease in shard 0's table, and the object file it was opened on: read while the key holds
// that version or none, and the key's newer version once another client has written one.
class storage_handle final : public fs::handle
{
public:
    storage_handle(storage_run& run, std::shared_ptr<conn> c, std::string bucket, std::string key, uint64_t id,
                   std::string lease)
        : m_run(run), m_store_alive(run.m_store.alive_token()), m_c(std::move(c)), m_bucket(std::move(bucket)),
          m_key(std::move(key)), m_id(id), m_lease(std::move(lease))
    {
        // A break that comes before the protocol has said where breaks go (its file is still being pinned) waits.
        *m_sink = [this](const fs::lease_break& b)
        {
            if (m_on_break)
                m_on_break(b);
            else
                m_early.push_back(b);
        };
        m_run.m_break_sinks[m_id] = m_sink;
        m_run.m_flush_sinks[m_id] = m_flush;
        // A staging of the key committed: the handle reads the object it made, even once the key is renamed; past a
        // durable journal's hold, which that commit lifts only once every handle is pinned again.
        *m_repin = [this](std::function<void()> done)
        {
            auto alive = m_alive;
            m_run.m_store.open_object_own(m_bucket, m_key, 0, [this, alive, done](open_result o)
            {
                if (!*alive)
                {
                    if (o.fd >= 0)
                        ::close(o.fd);
                    done();
                    return;
                }
                pin(std::move(o));
                done();
            });
        };
        m_run.m_pin_sinks.emplace(m_bucket + '\0' + m_key, m_repin);
        // A commit in place takes the key's file alone: the handle lets go of it, and reads through the staging.
        *m_unpin = [this]()
        {
            let_go(m_fd);
            m_fd = -1;
        };
        m_run.m_unpin_sinks.emplace(m_bucket + '\0' + m_key, m_unpin);
    }
    ~storage_handle() override
    {
        *m_alive = false;
        if (m_store_alive.expired() || !*m_store_alive.lock())
        {
            if (m_fd >= 0)
                ::close(m_fd);
            return;
        }
        m_run.m_break_sinks.erase(m_id);
        m_run.m_flush_sinks.erase(m_id);
        if (m_fd >= 0)
            m_run.m_loop.close_fd(m_fd);
        for (const int fd : m_close_after_reads)
            m_run.m_loop.close_fd(fd);
        // A handle its client closed told shard 0 already (closing); one dropped otherwise lets go here.
        if (m_closed)
            return;
        if (m_home_token)
            m_run.lock_home_release(m_home, m_home_token);
        bytes::writer w;
        w.u64(m_id);
        m_run.handle_op("G" + w.take(), [](fs::fs_err) {});
    }

    // A pinned descriptor let go of (a newer version pinned, a commit in place taking the file), closed once no read of
    // this handle may still use it: the loop's close cancels what is queued on it, which a client saw as ACCESS_DENIED.
    void let_go(int fd)
    {
        if (fd < 0)
            return;
        if (m_reads_out == 0)
            m_run.m_loop.close_fd(fd);
        else
            m_close_after_reads.push_back(fd);
    }
    void read_finished()
    {
        if (--m_reads_out == 0)
            for (const int fd : std::exchange(m_close_after_reads, {}))
                m_run.m_loop.close_fd(fd);
    }

    static bool plain(const object_meta& m) { return !is_encrypted(m) && !is_compressed(m) && !is_tiered(m); }

    // Whether `m`, the key's object now, is another file than the one this handle pinned: of another generation
    // (file_generation), which a commit of any open of the file keeps and a file made again under the key does not.
    bool another_file(const object_meta& m) const
    {
        return (m_fd >= 0 || m_borrowed || m_coded) && file_generation(m) != file_generation(m_meta);
    }

    // The object file as it was opened, when it is one the drive reads as it lies. When the file is the one this
    // shard's staging of the key holds, the handle reads through the staging and keeps no descriptor of its own (one
    // more for every open of a file a client writes, otherwise).
    void pin(open_result o)
    {
        if (o.status != st::ok || !m_run.app_allowed(m_c, "GET", m_bucket, m_key, {}, &o.meta))
        {
            if (o.fd >= 0)
                m_run.m_loop.close_fd(o.fd);
            return;
        }
        // An object stored sealed, packed or in a tier is opened again for each read and given decoded; nothing is
        // pinned, the version it is kept to compare.
        if (!plain(o.meta))
        {
            if (o.fd >= 0)
                m_run.m_loop.close_fd(o.fd);
            let_go(m_fd);
            m_fd = -1;
            m_borrowed.reset();
            m_meta = std::move(o.meta);
            m_coded = true;
            return;
        }
        m_coded = false;
        let_go(m_fd);
        if (auto live = std::static_pointer_cast<storage_staging>(m_run.live_staging(m_bucket, m_key));
            live && live->holds_file_of(o.fd))
        {
            m_run.m_loop.close_fd(o.fd);
            m_fd = -1;
            m_meta = std::move(o.meta);
            m_borrowed = std::move(live);
            return;
        }
        m_borrowed.reset();
        m_fd   = o.fd;
        m_off  = o.data_off;
        m_meta = std::move(o.meta);
    }

    void read(uint64_t off, uint32_t len, std::function<void(fs::fs_err, std::string)> cb) override
    {
        auto buf = std::make_shared<std::string>();
        socketley::string_room(*buf, len);
        read_into(off, len, buf->data(), [buf, cb = std::move(cb)](fs::fs_err e, uint32_t got)
        {
            buf->resize(e == fs::fs_err::ok ? got : 0);
            cb(e, std::move(*buf));
        });
    }

    void read_into(uint64_t off, uint32_t len, char* dst, std::function<void(fs::fs_err, uint32_t)> cb) override
    {
        // Another open of the key on this shard is writing it: its bytes are the file's until they are committed,
        // and then the object's, which a change after the commit (an S3 PUT) replaces.
        if (const auto live = m_run.live_staging(m_bucket, m_key); live && !live->bytes_settled())
        {
            live->read_into(off, len, dst, std::move(cb));
            return;
        }
        // The store's answer known now (a key of this shard) is acted on now, with no closure kept for it.
        st r;
        const object_meta* m;
        if (m_run.m_store.stat_known(m_bucket, m_key, r, m))
        {
            static const object_meta none;
            read_stated(r, m ? *m : none, off, len, dst, std::move(cb));
            return;
        }
        auto alive = m_alive;
        m_run.m_store.stat_object(m_bucket, m_key, [this, alive, off, len, dst, cb = std::move(cb)](st r, const object_meta& m) mutable
        {
            if (!*alive)
                return;
            read_stated(r, m, off, len, dst, std::move(cb));
        });
    }

    void file_pieces(uint64_t off, uint64_t len,
                     std::function<void(fs::fs_err, std::vector<fs::file_piece>)> cb) override
    {
        copy_view_of(off, len, [cb](fs::fs_err e, std::shared_ptr<copy_view> v)
        {
            std::vector<fs::file_piece> out;
            if (e == fs::fs_err::ok && v)
                for (copy_view::piece& p : v->pieces)
                    out.push_back({std::exchange(p.fd, -1), p.from, p.len});
            if (v)
                v->close_all();
            cb(e, std::move(out));
        }, true);
    }

    // [off, off + len) of the file as this open reads it, for a copy in the kernel: the same choice of file read_into
    // makes. fs_err::not_supported where the bytes are not one plain file's, or not all there; with `clamp` the range
    // is cut to the file's size first, and what lies past it is none.
    void copy_view_of(uint64_t off, uint64_t len, std::function<void(fs::fs_err, std::shared_ptr<copy_view>)> cb,
                      bool clamp = false)
    {
        if (const auto live = std::static_pointer_cast<storage_staging>(m_run.live_staging(m_bucket, m_key));
            live && !live->settled())
        {
            if (clamp)
                len = off < live->size() ? std::min(len, live->size() - off) : 0;
            auto v = std::make_shared<copy_view>();
            if (len && !live->copy_pieces(off, len, *v))
                v.reset();
            cb(v ? fs::fs_err::ok : fs::fs_err::not_supported, std::move(v));
            return;
        }
        auto alive = m_alive;
        m_run.m_store.stat_object(m_bucket, m_key, [this, alive, off, len, cb, clamp](st r, const object_meta& m)
        {
            if (!*alive)
                return;
            const bool there = r == st::ok && !is_delete_marker(m);
            if (!there || ((m_fd >= 0 || m_borrowed) && same_version(m, m_meta)))
            {
                pinned_view(off, len, cb, clamp);
                return;
            }
            if (another_file(m))
            {
                if (m_fd >= 0 || m_borrowed)
                    pinned_view(off, len, cb, clamp);
                else
                    cb(fs::fs_err::stale, nullptr);
                return;
            }
            m_run.m_store.open_object(m_bucket, m_key, 0, [this, alive, off, len, cb, clamp](open_result o)
            {
                if (!*alive)
                {
                    if (o.fd >= 0)
                        ::close(o.fd);
                    return;
                }
                pin(std::move(o));
                pinned_view(off, len, cb, clamp);
            });
        });
    }

    void renamed(std::string key) override
    {
        // The old name's sinks share the handle's block and do not lapse with the copies below, so they are taken out.
        const std::string was = m_bucket + '\0' + m_key;
        const auto take_out = [&was](auto& map, const auto& mine)
        {
            for (auto [it, end] = map.equal_range(was); it != end;)
                it = it->second.lock() == mine ? map.erase(it) : std::next(it);
        };
        take_out(m_run.m_pin_sinks, m_repin);
        take_out(m_run.m_unpin_sinks, m_unpin);
        m_key = std::move(key);
        m_repin = std::make_shared<std::function<void(std::function<void()>)>>(*m_repin);
        m_run.m_pin_sinks.emplace(m_bucket + '\0' + m_key, m_repin);
        m_unpin = std::make_shared<std::function<void()>>(*m_unpin);
        m_run.m_unpin_sinks.emplace(m_bucket + '\0' + m_key, m_unpin);
        bytes::writer w;
        w.u64(m_id);
        w.bytes(m_bucket + '\0' + m_key);
        m_run.handle_op("N" + w.take(), [](fs::fs_err) {});
    }

    void relock(std::vector<fs::range_req> give_up, std::vector<fs::range_req> take,
                std::function<void(fs::fs_err)> cb) override
    {
        // Held at a lock home, a change is taken there too, as lock() does: given up and taken again in turn.
        if (m_home_token)
        {
            fs::handle::relock(std::move(give_up), std::move(take), std::move(cb));
            return;
        }
        bytes::writer w;
        w.u64(m_id);
        for (const auto* list : {&give_up, &take})
        {
            w.u32(static_cast<uint32_t>(list->size()));
            for (const fs::range_req& r : *list)
            {
                w.u64(r.off);
                w.u64(r.len);
                w.flag(r.exclusive);
            }
        }
        auto alive = m_alive;
        m_run.handle_op("b" + w.take(), [alive, cb](fs::fs_err e)
        {
            if (*alive)
                cb(e);
        });
    }

    void lock(std::vector<fs::range_req> ranges, bool unlock, std::function<void(fs::fs_err)> cb) override
    {
        bytes::writer w;
        w.u64(m_id);
        w.flag(unlock);
        w.u32(static_cast<uint32_t>(ranges.size()));
        for (const fs::range_req& r : ranges)
        {
            w.u64(r.off);
            w.u64(r.len);
            w.flag(r.exclusive);
        }
        auto alive = m_alive;
        if (!m_home_token)
        {
            m_run.handle_op("B" + w.take(), [alive, cb](fs::fs_err e)
            {
                if (*alive)
                    cb(e);
            });
            return;
        }
        // Held at a lock home: taken here, then there, and given up here again where the home refuses them.
        std::string undo = w.take();
        m_run.handle_op("B" + std::string(undo), [this, alive, cb, ranges, unlock, undo](fs::fs_err e) mutable
        {
            if (!*alive)
                return;
            if (e != fs::fs_err::ok || !m_home_token)
            {
                cb(e);
                return;
            }
            m_run.lock_home_ranges(m_home, m_home_token, ranges, unlock, [this, alive, cb, unlock, undo](fs::fs_err h) mutable
            {
                if (!*alive)
                    return;
                if (h == fs::fs_err::ok || unlock)
                {
                    cb(fs::fs_err::ok);
                    return;
                }
                undo[8] = '\1';
                m_run.handle_op("B" + undo, [alive, cb, h](fs::fs_err)
                {
                    if (*alive)
                        cb(h);
                });
            });
        });
    }

    bool staged_size(uint64_t& size) const override
    {
        const auto live = m_run.live_staging(m_bucket, m_key);
        if (live && !live->bytes_settled())
            size = live->size();
        return live && !live->bytes_settled();
    }

    bool blocked(uint64_t off, uint64_t len, bool write) const override
    {
        return m_run.ranges_blocked(m_bucket + '\0' + m_key, m_id, off, len, write);
    }

    void on_break(std::function<void(const fs::lease_break&)> fn) override
    {
        m_on_break = std::move(fn);
        auto early = std::move(m_early);
        m_early.clear();
        for (const fs::lease_break& b : early)
            m_on_break(b);
    }

    void ack(uint32_t state, std::function<void(fs::fs_err)> cb) override
    {
        bytes::writer w;
        w.u64(m_id);
        w.bytes(m_lease);
        w.u32(state);
        auto alive = m_alive;
        m_run.handle_op("k" + w.take(), [alive, cb](fs::fs_err e)
        {
            if (*alive)
                cb(e);
        });
    }

    void on_flush(std::function<void(std::function<void()>)> fn) override { *m_flush = std::move(fn); }

    void renaming(std::function<void(fs::fs_err)> cb) override { renaming_onto({}, std::move(cb)); }

    void renaming_onto(std::string to, std::function<void(fs::fs_err)> cb) override
    {
        bytes::writer w;
        w.bytes(m_bucket + '\0' + m_key);
        w.flag(false);
        w.bytes(m_lease);
        w.bytes(to.empty() ? std::string() : m_bucket + '\0' + to);
        w.u8(static_cast<uint8_t>(m_proto));
        auto alive = m_alive;
        m_run.handle_op("T" + w.take(), [alive, cb](fs::fs_err e)
        {
            if (*alive)
                cb(e);
        });
    }

    void set_delete_pending(bool on, std::function<void(fs::fs_err)> cb) override
    {
        bytes::writer w;
        w.u64(m_id);
        w.flag(on);
        m_run.handle_op("d" + w.take(), std::move(cb));
    }

    // The open is held at the bucket's lock home too, as `token` there.
    void held_at(std::string home, uint64_t token)
    {
        m_home = std::move(home);
        m_home_token = token;
    }

    void closing(std::function<void(bool, bool)> cb) override
    {
        if (m_closed)
        {
            cb(false, true);
            return;
        }
        m_closed = true;
        if (m_home_token)
            m_run.lock_home_release(m_home, std::exchange(m_home_token, 0));
        bytes::writer w;
        w.u64(m_id);
        m_run.handle_call("c" + w.take(), [this, alive = m_alive, cb = std::move(cb)](fs::fs_err e, std::string_view rest)
        {
            const uint8_t bits = e == fs::fs_err::ok && !rest.empty() ? static_cast<uint8_t>(rest[0]) : 0;
            if (*alive)
                m_stream_removed = (bits & 2) != 0;
            cb((bits & 1) != 0, e == fs::fs_err::ok);
        });
    }

    bool stream_removed() const override { return m_stream_removed; }

    void written() override { changed(fs::break_cause::write); }

    void changed(fs::break_cause cause) override
    {
        // Only when this shard knows of another client's cache to break, so a write costs no round trip otherwise.
        const std::string k = m_bucket + '\0' + m_key;
        if (!m_run.leases_stale_on_write(k, m_lease))
            return;
        bytes::writer w;
        w.bytes(k);
        w.bytes(m_lease);
        w.u8(static_cast<uint8_t>(cause));
        w.u8(static_cast<uint8_t>(m_proto));
        m_run.handle_op("Y" + w.take(), [](fs::fs_err) {});
    }

    // The protocol its client speaks, which the breaks its writes and renames make are counted under.
    void spoken(fs::break_proto p) { m_proto = p; }

private:
    // A read of the version the store has for the key now.
    void read_stated(st r, const object_meta& m, uint64_t off, uint32_t len, char* dst,
                     std::function<void(fs::fs_err, uint32_t)> cb)
    {
        const bool there = r == st::ok && !is_delete_marker(m);
        if (!there || ((m_fd >= 0 || m_borrowed || m_coded) && same_version(m, m_meta)))
        {
            read_held(off, len, dst, std::move(cb));
            return;
        }
        // Another file under the key (deleted and made again, or put over S3): never this handle's. What it holds
        // of its own file is read, as when the key is gone; with nothing held, the handle is stale (SMB's
        // FILE_CLOSED), not the other file's.
        if (another_file(m))
        {
            if (m_fd >= 0 || m_borrowed)
                read_held(off, len, dst, std::move(cb));
            else
                cb(fs::fs_err::stale, 0);
            return;
        }
        // Another client wrote the key since: its bytes are the file's now.
        auto alive = m_alive;
        m_run.m_store.open_object(m_bucket, m_key, 0, [this, alive, off, len, dst, cb = std::move(cb)](open_result o) mutable
        {
            if (!*alive)
            {
                if (o.fd >= 0)
                    ::close(o.fd);
                return;
            }
            pin(std::move(o));
            read_held(off, len, dst, std::move(cb));
        });
    }

    // The version this handle has: from its descriptor, or through the staging that holds the file when it keeps none.
    void read_held(uint64_t off, uint32_t len, char* dst, std::function<void(fs::fs_err, uint32_t)> cb)
    {
        if (m_fd < 0 && m_borrowed)
            m_borrowed->read_into(off, len, dst, std::move(cb));
        else if (m_fd < 0 && m_coded)
            read_coded(off, len, dst, cb);
        else
            read_pinned(off, len, dst, cb);
    }

    // The version this open keeps, stored sealed, packed or in a tier: opened, and read decoded.
    void read_coded(uint64_t off, uint32_t len, char* dst, const std::function<void(fs::fs_err, uint32_t)>& cb)
    {
        auto alive = m_alive;
        m_run.m_store.open_object(m_bucket, m_key, 0, [this, alive, off, len, dst, cb](open_result o)
        {
            if (!*alive)
            {
                if (o.fd >= 0)
                    ::close(o.fd);
                return;
            }
            if (o.status != st::ok || !same_version(o.meta, m_meta))
            {
                if (o.fd >= 0)
                    m_run.m_loop.close_fd(o.fd);
                cb(o.status != st::ok ? err_of(o.status) : fs::fs_err::stale, 0);
                return;
            }
            const bool tier = is_tiered(o.meta);
            storage_staging::read_decoded(m_run, tier ? -1 : o.fd, o.data_off, o.meta, off, len, dst, cb);
            if (tier && o.fd >= 0)
                m_run.m_loop.close_fd(o.fd);
        });
    }

    // The pinned file's bytes for a copy, with the digests of its parts kept beside the object, read once per version.
    void pinned_view(uint64_t off, uint64_t len, const std::function<void(fs::fs_err, std::shared_ptr<copy_view>)>& cb,
                     bool clamp = false)
    {
        auto v = std::make_shared<copy_view>();
        if (clamp)
        {
            const uint64_t size = m_fd < 0 && m_borrowed ? m_borrowed->size() : m_meta.size;
            len = off < size ? std::min(len, size - off) : 0;
            if (len == 0)
            {
                cb(fs::fs_err::ok, std::move(v));
                return;
            }
        }
        if (m_fd < 0 && m_borrowed)
        {
            if (!m_borrowed->copy_pieces(off, len, *v))
                v.reset();
            cb(v ? fs::fs_err::ok : fs::fs_err::not_supported, std::move(v));
            return;
        }
        const int fd = m_fd >= 0 && off < m_meta.size && len <= m_meta.size - off ? ::fcntl(m_fd, F_DUPFD_CLOEXEC, 0) : -1;
        if (fd < 0)
        {
            cb(fs::fs_err::not_supported, nullptr);
            return;
        }
        v->pieces.push_back({fd, off, m_off + off, len});
        v->size = m_meta.size;
        const int pinned = m_fd;
        const object_meta meta = m_meta;
        auto alive = m_alive;
        v->still = [this, alive, pinned, meta]() { return *alive && m_fd == pinned && same_version(m_meta, meta); };
        if (m_digests_tried && same_version(m_digests_of, m_meta))
        {
            v->digests = m_digests;
            cb(fs::fs_err::ok, std::move(v));
            return;
        }
        // Read on the hash pool, as a staging reads the same file at its commit; a file of another version, or of
        // parts of another size than a drive's writes make, is no use and none is taken.
        auto got = std::make_shared<std::vector<part_digest>>();
        auto ok = std::make_shared<bool>(false);
        const int dirfd = m_run.m_store.bucket_dir_fd(m_bucket);
        const std::string rel = part_digests_rel_path(m_key);
        m_run.m_hash.submit(m_run.m_hash.next_lane(), [dirfd, rel, meta, got, ok]()
        {
            const int pfd = ::openat(dirfd, rel.c_str(), O_RDONLY | O_CLOEXEC);
            if (pfd < 0)
                return;
            std::string bytes(static_cast<size_t>(drive_max_parts) * 24 + 256, '\0');
            const ssize_t r = ::pread(pfd, bytes.data(), bytes.size(), 0);
            ::close(pfd);
            uint64_t part = 0;
            if (r > 0)
            {
                bytes.resize(static_cast<size_t>(r));
                *ok = decode_part_digests(bytes, meta, part, *got) && part == drive_part_bytes;
            }
        }, [this, alive, v, meta, got, ok, cb]()
        {
            if (!*alive)
            {
                v->close_all();
                return;
            }
            m_digests_tried = true;
            m_digests_of = meta;
            m_digests = *ok ? std::shared_ptr<const std::vector<part_digest>>(got) : nullptr;
            v->digests = m_digests;
            cb(fs::fs_err::ok, v);
        });
    }

    void read_pinned(uint64_t off, uint32_t len, char* dst, const std::function<void(fs::fs_err, uint32_t)>& cb)
    {
        if (m_fd < 0 || off >= m_meta.size)
        {
            cb(fs::fs_err::ok, 0);
            return;
        }
        const uint32_t n = static_cast<uint32_t>(std::min<uint64_t>(len, m_meta.size - off));
        auto alive = m_alive;
        ++m_reads_out;
        if (!m_run.m_io.pread(m_fd, dst, n, m_off + off, [this, alive, cb](int64_t r)
            {
                if (!*alive)
                    return;
                read_finished();
                if (r < 0)
                    cb(fs::fs_err::io, 0);
                else
                    cb(fs::fs_err::ok, static_cast<uint32_t>(r));
            }))
        {
            read_finished();
            cb(fs::fs_err::io, 0);
        }
    }

    storage_run&          m_run;
    std::weak_ptr<bool>   m_store_alive;
    std::shared_ptr<conn> m_c;
    std::string           m_bucket, m_key;
    uint64_t              m_id{0};
    std::string           m_lease;
    std::string           m_home;
    uint64_t              m_home_token{0};
    // What shard 0's table and a commit call through a weak pointer each, in one block that ends with the handle.
    struct sinks
    {
        std::function<void(const fs::lease_break&)> brk;
        std::function<void()>                       unpin;
        std::function<void(std::function<void()>)>  repin, flush;
    };
    std::shared_ptr<sinks> m_sinks{std::make_shared<sinks>()};
    std::shared_ptr<std::function<void(const fs::lease_break&)>> m_sink{m_sinks, &m_sinks->brk};
    std::function<void(const fs::lease_break&)> m_on_break;
    std::shared_ptr<std::function<void()>> m_unpin{m_sinks, &m_sinks->unpin};
    std::shared_ptr<std::function<void(std::function<void()>)>> m_repin{m_sinks, &m_sinks->repin};
    std::shared_ptr<std::function<void(std::function<void()>)>> m_flush{m_sinks, &m_sinks->flush};
    std::vector<fs::lease_break> m_early;
    int                   m_fd{-1};
    // Reads of the pinned file in flight, and descriptors let go of that wait for them to end.
    uint32_t              m_reads_out{0};
    std::vector<int>      m_close_after_reads;
    size_t                m_off{0};
    object_meta           m_meta;
    // The staging that holds the file of the version this handle reads, when the handle keeps no descriptor of it.
    std::shared_ptr<storage_staging> m_borrowed;
    // Closed by its client (closing): shard 0 has let go of it already.
    bool                  m_closed{false};
    fs::break_proto       m_proto{fs::break_proto::other};
    // A named stream's: its close was the last open of the stream set to be removed (stream_removed).
    bool                  m_stream_removed{false};
    // The version it keeps is stored sealed, packed or in a tier, and read decoded (read_coded), never pinned.
    bool                  m_coded{false};
    // The parts' digests of the version m_digests_of, read for a copy from it (null when the object keeps none).
    bool                  m_digests_tried{false};
    object_meta           m_digests_of;
    std::shared_ptr<const std::vector<part_digest>> m_digests;
    std::shared_ptr<bool> m_alive{std::make_shared<bool>(true)};
};

void storage_staging::copy_from(std::shared_ptr<fs::handle> src, uint64_t from, uint64_t len, uint64_t off,
                                std::function<void(fs::fs_err)> cb)
{
    m_folder_told = false;
    auto hd = std::dynamic_pointer_cast<storage_handle>(src);
    if (!hd || len == 0 || m_failing)
    {
        cb(fs::fs_err::not_supported);
        return;
    }
    if (const uint64_t max = m_run.m_store.options().max_object_bytes; off > max || len > max - off)
    {
        cb(fs::fs_err::too_large);
        return;
    }
    auto self = shared_from_this();
    hd->copy_view_of(from, len, [this, self, from, len, off, cb](fs::fs_err e, std::shared_ptr<copy_view> v)
    {
        uint64_t have = 0;
        if (v)
            for (const copy_view::piece& p : v->pieces)
                have += p.len;
        // Fewer bytes than asked is the source's end, which the copy through memory tells as the protocol says.
        if (e != fs::fs_err::ok || !v || have != len)
        {
            if (v)
                v->close_all();
            cb(fs::fs_err::not_supported);
            return;
        }
        run_copy(std::move(v), from, len, off, cb);
    });
}

// ─── The backing ────────────────────────────────────────────────────────────

storage_backing::storage_backing(storage_run& run) : m_run(run) {}

bool storage_backing::mesh_login_of(const fs::who& w, std::string& user, std::string& account)
{
    const share_set* file = m_run.current_shares();
    sockaddr_storage peer{};
    if (!file || !sockaddr_of(w.address, peer))
        return false;
    const sockaddr* psa = reinterpret_cast<const sockaddr*>(&peer);
    for (const share_rule& r : file->shares)
        if (r.mesh_login && (r.protocols & share_smb))
            for (const share_rule::mesh_from& m : r.from_mesh)
                if (const socketley::net::mesh_whois* wf = m_run.mesh_whois_of(m.node))
                    if (const socketley::net::mesh_identity* id = wf->lookup(psa);
                        id && !id->user.empty() && (m.tag.empty() || id->is(m.tag)))
                    {
                        user = id->user;
                        account = "mesh:" + m.node;
                        return true;
                    }
    return false;
}

auth_verdict storage_backing::user_verdict(const fs::who& w)
{
    // Without an account `user` is an access key; with one (an idp's, a mesh node, a keytab's realm, the user's own
    // for its password or SSH key) it is the id of this storage's user, as the web interface's sign-in names it.
    return w.account.empty() ? m_run.m_auth->authorize_key(w.user) : m_run.m_auth->authorize_identity(w.user);
}

bool storage_backing::is_user(std::string_view id)
{
    return m_run.m_auth && m_run.m_auth->authorize_identity(id).allowed;
}

std::shared_ptr<conn> storage_backing::judge(const fs::who& w)
{
    auto c = std::make_shared<conn>();
    c->run = &m_run;
    // A policy's aws:SourceIp sees the drive's client, as it sees an HTTP one.
    c->peer = w.address;
    c->ip_known = ip_of(w.address, c->ip);
    if (w.protocol == "rpc" && w.user.empty() && !w.guest)
        return c;
    // A WebDAV request was judged as its own conn before it came to the open table, where its stand-in has no rights.
    if (w.guest || !m_run.m_auth || w.protocol == "webdav")
    {
        c->anonymous = true;
        return c;
    }
    const auth_verdict v = user_verdict(w);
    // Signed in, and no user here now: not a guest, which a share or a policy may let in, but nobody (audit K1).
    if (!v.allowed && !v.anonymous)
    {
        c->refused = true;
        return c;
    }
    c->user      = v.user;
    c->principal = v.principal;
    c->anonymous = v.anonymous;
    return c;
}

std::shared_ptr<conn> storage_backing::judge(const fs::who& w, const fs::share& s)
{
    const uint64_t generation = m_run.m_auth ? m_run.m_auth->generation() : 0;
    for (const judged& j : m_judged)
        if (j.c && j.generation == generation && j.guest == w.guest && j.grants == s.grants &&
            j.read_only == s.read_only && j.guest_ok == s.guest_ok && j.guest_writes == s.guest_writes &&
            j.user == w.user && j.address == w.address && j.protocol == w.protocol && j.account == w.account &&
            j.parent_lease == w.parent_lease && j.bucket == s.bucket && j.prefix == s.prefix)
            return j.c;
    auto c = judge(w);
    // A guest is what its guest share lets it be: a reader, a writer with `write = *`.
    c->share_grants = c->refused    ? 0
                      : !c->anonymous ? s.grants
                      : s.guest_ok  ? static_cast<uint8_t>(fs::grant_read | (s.guest_writes ? fs::grant_write : 0))
                                    : 0;
    c->share_read_only = s.read_only || (w.guest && !s.guest_writes);
    c->share_bucket = s.bucket;
    c->share_prefix = s.prefix;
    c->parent_lease = w.parent_lease;
    judged& j = m_judged[m_judged_next++ % m_judged.size()];
    j.user = w.user;
    j.address = w.address;
    j.protocol = w.protocol;
    j.account = w.account;
    j.parent_lease = w.parent_lease;
    j.bucket = s.bucket;
    j.prefix = s.prefix;
    j.generation = generation;
    j.grants = s.grants;
    j.guest = w.guest;
    j.read_only = s.read_only;
    j.guest_ok = s.guest_ok;
    j.guest_writes = s.guest_writes;
    j.c = c;
    return c;
}

const share_set* storage_run::current_shares()
{
    if (!m_shares.configured())
        return nullptr;
    // Looked at again at most once a second: a stat, and a read only when the file changed.
    if (const uint64_t now = m_store.now_ms(); now - m_shares_looked >= 1000 || m_shares_looked == 0)
    {
        m_shares_looked = now;
        std::string why;
        bool read = false;
        if (!m_shares.refresh([&read](share_set& s, std::string_view text, std::string& w)
                              {
                                  read = parse_shares(text, s, w);
                                  return read;
                              }, why))
            LOG_WARN(("storage: --shares: " + why + "; the shares read before stay").c_str());
        // The lifecycle rules `recycle` keeps, made by the first shard as the file it read says.
        if (read && m_store.shard() == 0)
        {
            m_recycle_unkept.clear();
            m_recycle_looked = now;
            recycle_apply(m_shares.value());
        }
        // A mesh node the new file names without its whois file admits no one by mesh, which the log says.
        if (read)
            if (const std::string mesh_why = mesh_refusal(m_shares.value()); !mesh_why.empty())
                LOG_WARN(("storage: --shares: " + mesh_why + "; no address is taken by it").c_str());
    }
    return &m_shares.value();
}

void storage_backing::ids_of(const fs::who& w, uint32_t& uid, uint32_t& gid)
{
    uid = gid = 1000;
    const auto c = judge(w);
    if (c->user)
    {
        uid = c->user->uid;
        gid = c->user->gid;
    }
}

const std::vector<share_snapshot>& storage_run::current_snapshots()
{
    if (!m_snapshots.configured())
        m_snapshots.set_path(m_store.options().dir + "/.fs/snapshots");
    if (const uint64_t now = m_store.now_ms(); now - m_snapshots_looked >= 1000 || m_snapshots_looked == 0)
    {
        m_snapshots_looked = now;
        std::string why;
        if (::access(m_snapshots.path().c_str(), F_OK) == 0 &&
            !m_snapshots.refresh([](std::vector<share_snapshot>& s, std::string_view text, std::string& w)
                                 { return parse_snapshots(text, s, w); }, why))
            LOG_WARN(("storage: the snapshots are not read: " + why + "; those read before stay").c_str());
    }
    return m_snapshots.value();
}

std::string storage_run::snapshot_verb(const std::vector<std::string>& words)
{
    if (words.size() < 3 || words.size() > 4 || (words.size() == 4 && words[3] != "remove"))
        return "error: snapshot <share> <name> [remove]";
    const std::string& share = words[1];
    const std::string& name = words[2];
    if (!valid_snapshot_name(name))
        return "error: a snapshot's name is 1 to 64 letters, digits, '.', '_' or '-'";
    // The share as the share file names it, or a bucket of its name without one.
    std::string bucket, prefix, shown = share;
    const auto lower = [](std::string x)
    {
        for (char& ch : x)
            if (ch >= 'A' && ch <= 'Z')
                ch = static_cast<char>(ch + 32);
        return x;
    };
    if (const share_set* file = current_shares())
    {
        for (const share_rule& r : file->shares)
            if (lower(r.name) == lower(share))
            {
                bucket = r.bucket;
                prefix = r.prefix;
                shown = r.name;
            }
    }
    else if (m_store.has_bucket(share))
        bucket = share;
    if (bucket.empty())
        return "error: no share " + share;
    std::vector<share_snapshot> all = current_snapshots();
    const auto it = std::find_if(all.begin(), all.end(), [&](const share_snapshot& s)
    {
        return lower(s.share) == lower(shown) && s.name == name;
    });
    if (words.size() == 4)
    {
        if (it == all.end())
            return "error: " + shown + " has no snapshot " + name;
        all.erase(it);
    }
    else
    {
        if (it != all.end())
            return "error: " + shown + " has a snapshot " + name + " already";
        if (m_store.bucket_versioning(bucket) == versioning::off)
            return "error: the bucket " + bucket + " keeps no versions, so a snapshot of " + shown + " would keep nothing";
        all.push_back({shown, name, static_cast<int64_t>(m_store.now_ms()), bucket, prefix});
    }
    const std::string dir = m_store.options().dir + "/.fs";
    if (::mkdir(dir.c_str(), 0700) != 0 && errno != EEXIST)
        return "error: cannot make " + dir + ": " + std::strerror(errno);
    std::string why;
    if (!socketley::replace_file(dir + "/snapshots", format_snapshots(all), socketley::durability::data_and_dir, &why))
        return "error: the snapshots are not written: " + why;
    m_snapshots_looked = 0;
    return {};
}

std::vector<fs::share> storage_backing::shares(const fs::who& w)
{
    std::vector<fs::share> out;
    const auto c = judge(w);
    const bool nfs = w.protocol == "nfs";
    // NFS names no user of its own: each share's squash, certificate or mesh user is judged below.
    if (c->refused && !nfs)
        return out;
    const bool anonymous = m_run.m_owner.get_anonymous();
    const share_set* file = m_run.current_shares();
    if (!file)
    {
        // Without --shares every bucket the user may list is a share of its name; a guest's only on this machine and
        // private networks.
        if (w.guest)
        {
            sockaddr_storage peer{};
            if (!sockaddr_of(w.address, peer) || !address_is_private(reinterpret_cast<const sockaddr*>(&peer)))
                return out;
        }
        for (const bucket_info& b : m_run.m_store.buckets())
            if (m_run.lists_bucket(c, b))
            {
                fs::share s;
                s.name     = b.name;
                s.bucket   = b.name;
                s.guest_ok = anonymous;
                s.versions_ms = share_rule{}.versions_ms;
                if (m_run.m_store.bucket_versioning(b.name) != versioning::off)
                    s.recycle = "#recycle";
                out.push_back(std::move(s));
            }
        return out;
    }
    sockaddr_storage peer{};
    const bool addressed = sockaddr_of(w.address, peer);
    const std::vector<bucket_info> all = m_run.m_store.buckets();
    const std::string_view user = c->anonymous || !c->user ? std::string_view{} : std::string_view(c->user->id);
    static const std::vector<std::string> none;
    const std::vector<std::string>& groups = c->anonymous || !c->user ? none : c->user->groups;
    const uint8_t protocol = nfs ? share_nfs : w.protocol == "sftp" ? share_sftp : w.protocol == "ftp" ? share_ftp : share_smb;
    for (const share_rule& r : file->shares)
    {
        // Offered from the addresses it names, of a bucket that is there, to a user the share grants something or
        // who may list the bucket. Over NFS a client with a verified certificate is the user its name maps to
        // (tls_user); one without, only from `from` and as the `squash` user.
        if (!(r.protocols & protocol))
            continue;
        // From the blocks it names, or from an address a mesh node it names says is its network's (share_P76 5.4): a
        // member's own address, with a tag only a member that has it; behind a router the router's, never a user.
        const sockaddr* psa = reinterpret_cast<const sockaddr*>(&peer);
        const bool by_block = !r.from.empty() && addressed && ip_block::any_contains(r.from, psa);
        std::optional<socketley::net::mesh_identity> mesh_id;
        std::string mesh_node;
        if (!by_block && !r.from_mesh.empty() && addressed)
            for (const share_rule::mesh_from& m : r.from_mesh)
                if (const socketley::net::mesh_whois* wf = m_run.mesh_whois_of(m.node))
                    if (const socketley::net::mesh_identity* id = wf->lookup(psa); id && (m.tag.empty() || id->is(m.tag)))
                    {
                        mesh_id = *id;
                        mesh_node = m.node;
                        break;
                    }
        if ((!r.from.empty() || !r.from_mesh.empty()) && !by_block && !mesh_id)
            continue;
        // The mesh user of the address, where it is a member's own and the member has one.
        const std::string mesh_user = mesh_id ? mesh_id->user : std::string();
        // bind_user = mesh: a signed-in session only by that user (an SMB, SFTP or FTP session; NFS is that user).
        if (r.bind_user_mesh && !nfs && (mesh_user.empty() || user.empty() || user != mesh_user))
            continue;
        std::string nfs_user, nfs_account;
        if (nfs)
        {
            // A certificate's name; else the mesh user of a member's own address (the uid AUTH_SYS claims is never
            // taken); else, from what `from` names, the squash user.
            if (!w.principal.empty())
                nfs_user = tls_user_of(r, w.principal);
            else if (!mesh_user.empty())
            {
                nfs_user = mesh_user;
                nfs_account = "mesh:" + mesh_node;
            }
            else if (by_block || mesh_id)
                nfs_user = r.squash;
            if (nfs_user.empty())
                continue;
        }
        const auto b = std::find_if(all.begin(), all.end(), [&r](const bucket_info& i) { return i.name == r.bucket; });
        std::shared_ptr<conn> as_squash;
        if (nfs)
        {
            fs::who sw = w;
            sw.user = nfs_user;
            sw.account = nfs_account;
            as_squash = judge(sw);
            if (as_squash->refused || as_squash->anonymous || !as_squash->user)
                continue;
        }
        const uint8_t grants = nfs ? grants_of(r, as_squash->user->id, as_squash->user->groups) : grants_of(r, user, groups);
        // A guest is offered only a guest share (with --anonymous), and one without `from` only on this machine and
        // private networks, never from the Internet (share_P76 6.3.4).
        const bool guest_share = anonymous && r.guest;
        if (w.guest && (!guest_share || (r.from.empty() && (!addressed ||
                                                            !address_is_private(reinterpret_cast<const sockaddr*>(&peer))))))
            continue;
        if (b == all.end() || (!w.guest && !grants && !m_run.lists_bucket(nfs ? as_squash : c, *b)))
            continue;
        fs::share s;
        s.name       = r.name;
        s.bucket     = r.bucket;
        s.prefix     = r.prefix;
        s.read_only  = r.read_only;
        s.guest_ok   = guest_share;
        s.guest_writes = guest_share && std::find(r.write.begin(), r.write.end(), "*") != r.write.end();
        s.versions_ms = r.versions_ms;
        s.commit_after_ms = r.commit_after_ms;
        s.time_machine_bytes = r.time_machine_bytes;
        s.squash     = nfs ? nfs_user : r.squash;
        s.squash_account = nfs ? nfs_account : std::string();
        s.comment    = r.comment;
        s.browseable = r.browseable;
        s.from_named = !r.from.empty() || !r.from_mesh.empty();
        s.persistent = r.persistent;
        s.grants     = grants;
        s.case_sensitive = r.case_sensitive;
        s.audit      = r.audit;
        s.worm_ms    = r.worm_ms;
        s.veto       = r.veto;
        s.denied_ext = r.extensions_denied;
        s.hide_dot   = r.hide_dot;
        s.max_file   = r.max_file;
        s.quota_bytes = r.quota_bytes;
        // `home`: the user's own folder of it, which a guest has none of.
        if (r.home)
        {
            const std::string_view who = nfs ? std::string_view(nfs_user) : user;
            if (who.empty() || who.find('/') != std::string_view::npos)
                continue;
            s.prefix = r.prefix + std::string(who) + "/";
        }
        if (!r.recycle_name.empty() && m_run.m_store.bucket_versioning(r.bucket) != versioning::off)
            s.recycle = r.recycle_name;
        out.push_back(std::move(s));
    }
    return out;
}

void storage_backing::check_ntlm(const fs::who& w, const ntlm::authenticate& a, std::string challenge,
                                 std::function<void(fs::ntlm_check)> cb)
{
    // A user of this storage's credentials signs in by its secret, here.
    const std::string nt = nt_hash(a.user);
    const std::string idp(m_run.m_owner.get_idp());
    if (!nt.empty() || idp.empty())
    {
        fs::backing::check_ntlm(w, a, std::move(challenge), std::move(cb));
        return;
    }
    // Else by a drive password of the --idp runtime, which keeps its NT hashes and answers only whether one held.
    const auto bad = [](std::string_view s) { return s.find('\n') != std::string_view::npos; };
    if (a.user.empty() || bad(a.user) || bad(a.domain))
    {
        cb({});
        return;
    }
    std::string payload(socketley::idp::command_marker);
    payload += "ntlm\n" + a.user + "\n" + a.domain + "\n" + hex_encode(challenge) + "\n" + hex_encode(a.nt_response) +
               "\n" + hex_encode(a.encrypted_session_key) + "\n" + std::to_string(a.flags);
    std::weak_ptr<bool> alive = m_run.m_store.alive_token();
    m_run.m_transport.ask(idp, std::move(payload), [this, alive, cb](bool ok, std::string_view reply)
    {
        if (alive.expired() || !*alive.lock())
            return;
        fs::ntlm_check c;
        // ok <account id> TAB <ms> TAB <device id> TAB <session key, hex> TAB <username>
        if (!ok || !reply.starts_with("ok "))
        {
            cb(std::move(c));
            return;
        }
        std::vector<std::string_view> f;
        for (std::string_view rest = reply.substr(3);;)
        {
            const size_t tab = rest.find('\t');
            f.push_back(rest.substr(0, tab));
            if (tab == std::string_view::npos)
                break;
            rest = rest.substr(tab + 1);
        }
        int64_t ms = 0;
        // The idp says whose password it is, this storage whether that account is a user here (audit K1).
        if (f.size() == 5 && std::from_chars(f[1].data(), f[1].data() + f[1].size(), ms).ec == std::errc{} &&
            hex_decode(f[3], c.key) && c.key.size() == 16 && !f[0].empty() && !f[2].empty() && is_user(f[4]))
        {
            c.ok        = true;
            c.account   = std::string(f[0]);
            c.issued_ms = ms;
            c.sid       = std::string(f[2]);
            c.username  = std::string(f[4]);
        }
        cb(std::move(c));
    });
}

void storage_backing::check_password(const fs::who& w, std::string user, std::string password,
                                     std::function<void(fs::ntlm_check)> cb)
{
    const bool idp = !std::string(m_run.m_owner.get_idp()).empty();
    // The password is kept only where an idp is asked after the runtime's own users said no.
    m_run.drive_login(user, idp ? password : std::move(password),
                      [this, alive = m_alive, w, user, password = idp ? std::move(password) : std::string(),
                       idp, cb = std::move(cb)](auth_verdict v) mutable
    {
        if (!*alive)
            return;
        if (v.allowed && v.user && !v.user->disabled)
        {
            OPENSSL_cleanse(password.data(), password.size());
            fs::ntlm_check c;
            c.ok = true;
            c.username = v.user->id;
            c.account = v.user->id;
            cb(std::move(c));
            return;
        }
        if (!idp)
        {
            cb({});
            return;
        }
        fs::backing::check_password(w, std::move(user), std::move(password), std::move(cb));
    });
}

bool storage_backing::kerberos_ready()
{
    const std::string idp(m_run.m_owner.get_idp());
    const share_set* file = m_run.current_shares();
    const std::string ad = file ? file->keytab : std::string();
    if (idp.empty() && ad.empty())
    {
        m_krb.reset();
        return false;
    }
    const int64_t now = socketley::wall::now_ms();
    if (m_krb && now - m_krb_checked_ms < 60000)
        return true;
    m_krb_checked_ms = now;
    // Both files' times and names: either changed, both are read again.
    const auto stamp_of = [](const std::string& path)
    {
        struct stat sb{};
        if (path.empty() || ::stat(path.c_str(), &sb) != 0)
            return std::string("-");
        return std::to_string(static_cast<int64_t>(sb.st_mtim.tv_sec) * 1000000000 + sb.st_mtim.tv_nsec);
    };
    const std::string idp_path = idp.empty() ? std::string() : socketley::idp::idp_keytab_path(idp);
    const std::string stamp = idp_path + "\t" + stamp_of(idp_path) + "\t" + ad + "\t" + stamp_of(ad);
    if (m_krb && stamp == m_krb_stamp)
        return true;
    std::vector<krb5::keytab_entry> keys, ad_keys;
    if (!idp.empty())
        socketley::idp::read_idp_keytab(idp, keys);
    m_krb_idp_realm = keys.empty() ? std::string() : keys.front().realm;
    if (!ad.empty())
    {
        std::string bytes, why;
        if (!socketley::read_file(ad, bytes, {.missing_ok = false, .max_bytes = 1u << 20}, &why) ||
            !krb5::decode_keytab(bytes, ad_keys) || ad_keys.empty())
        {
            ad_keys.clear();
            if (stamp != m_krb_stamp)
                LOG_WARN(("storage: the keytab " + ad + " of the share file is not read: " +
                          (why.empty() ? std::string("not a keytab with keys") : why)).c_str());
        }
    }
    m_krb_ad_realm = ad_keys.empty() ? std::string() : ad_keys.front().realm;
    keys.insert(keys.end(), std::make_move_iterator(ad_keys.begin()), std::make_move_iterator(ad_keys.end()));
    m_krb_stamp = stamp;
    if (keys.empty())
    {
        m_krb.reset();
        return false;
    }
    if (m_krb)
        m_krb->set_keys(std::move(keys));
    else
        m_krb = std::make_unique<krb5::acceptor>(std::move(keys), [](int64_t& s, int32_t& us)
        {
            const int64_t ms = socketley::wall::now_ms();
            s = ms / 1000;
            us = static_cast<int32_t>((ms % 1000) * 1000);
        });
    return true;
}

void storage_backing::accept_kerberos(const fs::who& w, std::string token, std::function<void(fs::kerberos_check)> cb)
{
    (void)w;
    fs::kerberos_check out;
    if (!kerberos_ready())
    {
        cb(std::move(out));
        return;
    }
    krb5::accepted a;
    std::string why;
    if (!m_krb->accept(token, a, out.error_token, why) || a.client.names.size() != 1)
    {
        LOG_INFO(("storage: a Kerberos sign-in refused: " + (why.empty() ? std::string("a principal of several names") : why)).c_str());
        cb(std::move(out));
        return;
    }
    const std::string user = a.client.names.front();
    const std::string principal = user + "@" + a.crealm;
    // An Active Directory's user (the share file's keytab) is this storage's user of the same name.
    if (!m_krb_ad_realm.empty() && a.crealm == m_krb_ad_realm && a.crealm != m_krb_idp_realm)
    {
        fs::kerberos_check c;
        if (!is_user(user))
        {
            LOG_INFO(("storage: a Kerberos sign-in refused: " + principal + " is no user of this storage").c_str());
            cb(std::move(c));
            return;
        }
        c.ok = true;
        c.username = user;
        c.account = principal;
        c.principal = principal;
        c.key = a.session.bytes;
        c.key_etype = a.session.etype;
        c.answer = a.ap_rep;
        cb(std::move(c));
        return;
    }
    // The account behind the principal, asked of the idp, which says whether it may still sign in.
    std::string payload(socketley::idp::command_marker);
    payload += "kerberos\n" + user;
    std::weak_ptr<bool> alive = m_run.m_store.alive_token();
    m_run.m_transport.ask(std::string(m_run.m_owner.get_idp()), std::move(payload),
                          [this, alive, a, principal, cb = std::move(cb)](bool ok, std::string_view reply) mutable
    {
        if (alive.expired() || !*alive.lock())
            return;
        fs::kerberos_check c;
        // ok <account id> TAB <ms> TAB <username>
        if (ok && reply.starts_with("ok "))
        {
            std::vector<std::string_view> f;
            for (std::string_view rest = reply.substr(3);;)
            {
                const size_t tab = rest.find('\t');
                f.push_back(rest.substr(0, tab));
                if (tab == std::string_view::npos)
                    break;
                rest = rest.substr(tab + 1);
            }
            int64_t ms = 0;
            if (f.size() == 3 && !f[0].empty() && is_user(f[2]) &&
                std::from_chars(f[1].data(), f[1].data() + f[1].size(), ms).ec == std::errc{})
            {
                c.ok = true;
                c.account = std::string(f[0]);
                c.issued_ms = ms;
                c.username = std::string(f[2]);
                c.principal = principal;
                c.key = a.session.bytes;
                c.key_etype = a.session.etype;
                c.answer = a.ap_rep;
            }
        }
        cb(std::move(c));
    });
}

void storage_backing::kdc_proxy(const fs::who& w, std::string request, std::function<void(bool, std::string)> cb)
{
    (void)w;
    const std::string idp(m_run.m_owner.get_idp());
    if (idp.empty() || request.size() > 64 * 1024)
    {
        cb(false, {});
        return;
    }
    std::string payload(socketley::idp::command_marker);
    payload += "krb\n" + hex_encode(request);
    m_run.m_transport.ask(idp, std::move(payload), [cb = std::move(cb)](bool ok, std::string_view reply)
    {
        std::string out;
        if (!ok || !reply.starts_with("ok ") || !hex_decode(reply.substr(3), out) || out.empty())
        {
            cb(false, {});
            return;
        }
        cb(true, std::move(out));
    });
}

bool storage_backing::still_signed_in(const fs::who& w)
{
    if (w.guest)
        return true;
    // Its user is one of this storage's still: the key not taken away, the account's user not removed or disabled.
    if (!m_run.m_auth || !user_verdict(w).allowed)
        return false;
    // Only an idp's sign-in has a time the idp may have ended it after.
    if (w.issued_ms == 0)
        return true;
    bool admin = false;
    return m_run.m_idp.enabled() && m_run.m_idp.holds(w.account, w.issued_ms, w.sid, admin);
}

std::string storage_backing::nt_hash(std::string_view user)
{
    if (!m_run.m_auth)
        return {};
    const std::string secret = m_run.m_auth->smb_secret(user);
    // A short secret is a password NTLM's proof gives away to anyone who records one sign-in.
    if (!secret.empty() && secret.size() < 20)
    {
        if (m_short_said.insert(std::string(user)).second)
            LOG_WARN(("storage: the secret of " + std::string(user) +
                      " is shorter than 20 characters, which SMB does not sign in with").c_str());
        return {};
    }
    return secret.empty() ? std::string{} : ntlm::nt_hash(secret);
}

namespace
{

// The one count of an address's failed sign-ins, the WebDAV drive's on shard 0 and every shard's SMB ones.
std::string signin_body(char kind, const fs::who& w)
{
    client_ip ip;
    bytes::writer b;
    b.bytes(ip_of(w.address, ip) ? storage_run::miss_key_of(ip) : w.address.substr(0, 64));
    return std::string(1, kind) + b.take();
}

}   // namespace

void storage_backing::may_sign_in(const fs::who& w, std::function<void(int64_t)> cb)
{
    m_run.handle_call(signin_body('I', w), [cb](fs::fs_err e, std::string_view answer)
    {
        bytes::reader r(answer);
        uint64_t wait = 0;
        cb(e == fs::fs_err::ok && r.u64(wait) ? static_cast<int64_t>(std::min<uint64_t>(wait, INT64_MAX)) : -1);
    });
}

void storage_backing::signed_out(const fs::who& w)
{
    fs::audit_record ar;
    ar.action = "signout";
    m_run.audit(w, std::move(ar));
}

void storage_backing::signed_in(const fs::who& w, bool held)
{
    fs::audit_record ar;
    ar.action = held ? "signin" : "signin_refused";
    ar.result = held ? "ok" : "access";
    m_run.audit(w, std::move(ar));
    std::string body = signin_body('J', w);
    body += held ? '\1' : '\0';
    m_run.handle_call(std::move(body), [](fs::fs_err, std::string_view) {});
}

bool storage_backing::congested() const
{
    // Half the table of requests awaiting an answer: what frames start stops there, and the requests that work
    // already begun makes (a commit another shard's open asks for) always find room.
    return m_run.m_transport.pending() >= request_channel::parked_bound() / 2;
}

size_t storage_backing::request_budget() const
{
    // A frame asks the other shards one thing at a time (a stat, then the open's table, then a commit), so a quarter
    // of the table of requests awaiting an answer leaves the rest to what that work asks on its way.
    return std::max<size_t>(1, request_channel::parked_bound() / 4);
}

void storage_backing::when_uncongested(std::function<void()> fn)
{
    if (!congested())
    {
        fn();
        return;
    }
    m_run.m_uncongested.push_back(std::move(fn));
}

// ─── Versions (fs_versions) ─────────────────────────────────────────────────

namespace
{

fs::version_entry version_of_item(const version_item& it)
{
    fs::version_entry v;
    v.id       = std::string(version_id_of(it.meta));
    v.mtime_ms = it.meta.mtime_ms;
    v.size     = it.meta.size;
    v.etag     = it.meta.etag();
    v.deleted  = is_delete_marker(it.meta);
    v.latest   = it.latest;
    return v;
}

// The versions under a prefix a page at a time, `each` told every item until it says stop or `limit` items were seen,
// `done` once with how the walk ended.
// Whether a key whose newest version is `m` is in the trash (the recycle view, WebDAV's ?trash): a delete marker,
// unless a rename left it, which names where the file went (moved_to_extra).
bool in_trash(const object_meta& m)
{
    return is_delete_marker(m) && moved_to_of(m).empty();
}

struct version_walk
{
    std::string bucket;
    version_query q;
    size_t seen{0}, limit{0};
    std::function<bool(const version_item&)> each;
    std::function<void(st)> done;
};

void walk_versions(storage_run& run, std::shared_ptr<version_walk> w)
{
    run.node().list_versions(w->bucket, w->q, [&run, w](st s, version_page p)
    {
        if (s != st::ok)
        {
            w->done(s);
            return;
        }
        for (const version_item& it : p.items)
        {
            ++w->seen;
            if (!w->each(it) || w->seen >= w->limit)
            {
                w->done(st::ok);
                return;
            }
        }
        if (!p.truncated || p.items.empty())
        {
            w->done(st::ok);
            return;
        }
        w->q.key_marker = p.items.back().key;
        w->q.version_marker = std::string(version_id_of(p.items.back().meta));
        walk_versions(run, w);
    });
}

}   // namespace

void storage_backing::attributes_touched(const fs::who& w, const fs::share& s, std::string key)
{
    (void)w;
    m_run.fs_attrs_changed(s.bucket, key, fs::change_action::touched);
}

void storage_backing::versions(const fs::who& w, const fs::share& s, std::string key,
                               std::function<void(fs::fs_err, std::vector<fs::version_entry>)> cb)
{
    auto c = judge(w, s);
    if (!m_run.app_allowed(c, "GET", s.bucket, key, "versionId"))
    {
        cb(fs::fs_err::access, {});
        return;
    }
    auto out = std::make_shared<std::vector<fs::version_entry>>();
    // The key's versions, then, where its newest version a rename made names the key it came from (moved_from_extra),
    // that key's versions from before the rename -- those behind the delete marker naming where the file went -- and
    // so on, up to moved_chain_max names back (share_P76 8.2.3).
    auto step = std::make_shared<std::function<void(std::string, std::string, size_t)>>();
    std::weak_ptr<std::function<void(std::string, std::string, size_t)>> weak = step;
    *step = [this, s, out, cb, weak](std::string at, std::string went_to, size_t links)
    {
        auto self = weak.lock();
        struct state
        {
            bool past{false};
            std::string from;
        };
        auto stt = std::make_shared<state>();
        stt->past = went_to.empty();
        auto wk = std::make_shared<version_walk>();
        wk->bucket = s.bucket;
        wk->q.prefix = at;
        wk->limit = 10000;
        // The key sorts first among those it is a prefix of; past its versions there is nothing more of it.
        wk->each = [out, at, went_to, stt](const version_item& it)
        {
            if (it.prefix || it.key != at)
                return it.key < at || it.prefix;
            if (!stt->past)
            {
                // An earlier name's versions newer than the rename are another file's, made under it since.
                stt->past = is_delete_marker(it.meta) && moved_to_of(it.meta) == went_to;
                return true;
            }
            fs::version_entry v = version_of_item(it);
            if (!went_to.empty())
            {
                v.key = at;
                v.latest = false;
            }
            if (stt->from.empty() && !is_delete_marker(it.meta))
                stt->from = std::string(moved_from_of(it.meta));
            out->push_back(std::move(v));
            return true;
        };
        wk->done = [out, cb, at, stt, links, self](st r)
        {
            if (r != st::ok)
            {
                cb(err_of(r), {});
                return;
            }
            if (!stt->from.empty() && stt->from != at && links < moved_chain_max && self)
            {
                (*self)(stt->from, at, links + 1);
                return;
            }
            // Newest first over every name; the key's own come first among those of one moment.
            std::stable_sort(out->begin(), out->end(), [](const fs::version_entry& a, const fs::version_entry& b)
            {
                return a.mtime_ms > b.mtime_ms;
            });
            cb(fs::fs_err::ok, std::move(*out));
        };
        walk_versions(m_run, wk);
    };
    // The walk holds its step (self) until it is over.
    (*step)(key, {}, 0);
}

void storage_backing::snapshots(const fs::who& w, const fs::share& s, size_t max,
                                std::function<void(fs::fs_err, std::vector<int64_t>)> cb)
{
    auto c = judge(w, s);
    if (!m_run.app_allowed(c, "GET", s.bucket, s.prefix, "versions"))
    {
        cb(fs::fs_err::access, {});
        return;
    }
    // Every time a version was made under the share (the second after it), the newest of a walk bounded so a share of
    // millions of versions answers in time; then thinned to `max`, spread evenly over the span, the newest always kept.
    auto times = std::make_shared<std::vector<int64_t>>();
    auto wk = std::make_shared<version_walk>();
    wk->bucket = s.bucket;
    wk->q.prefix = s.prefix;
    wk->limit = 200000;
    wk->each = [times](const version_item& it)
    {
        if (!it.prefix && !it.latest)
            times->push_back(fs::gmt_second_of(it.meta.mtime_ms));
        return true;
    };
    // A snapshot of the share is a moment too, which its name stands for in the store (fs_snapshots.h).
    for (const int64_t at : named_snapshots(s))
        times->push_back(at);
    wk->done = [times, max, cb](st r)
    {
        std::vector<int64_t>& t = *times;
        std::sort(t.begin(), t.end(), std::greater<>());
        t.erase(std::unique(t.begin(), t.end()), t.end());
        if (max && t.size() > max)
        {
            std::vector<int64_t> kept;
            kept.reserve(max);
            for (size_t i = 0; i < max; ++i)
                kept.push_back(t[i * (t.size() - 1) / (max > 1 ? max - 1 : 1)]);
            t = std::move(kept);
        }
        cb(err_of(r), std::move(t));
    };
    walk_versions(m_run, wk);
}

std::vector<int64_t> storage_backing::named_snapshots(const fs::share& s)
{
    std::vector<int64_t> out;
    for (const share_snapshot& sn : m_run.current_snapshots())
        if (sn.bucket == s.bucket && sn.prefix == s.prefix)
            out.push_back(sn.at_ms / 1000 * 1000);
    std::sort(out.begin(), out.end(), std::greater<>());
    return out;
}

void storage_backing::version_at(const fs::who& w, const fs::share& s, std::string key, int64_t at_ms,
                                 std::function<void(fs::fs_err, fs::version_entry, fs::node)> cb)
{
    versions(w, s, key, [s, key, at_ms, cb](fs::fs_err e, std::vector<fs::version_entry> vs)
    {
        if (e != fs::fs_err::ok)
        {
            cb(e, {}, {});
            return;
        }
        // Newest first: the first made at or before the time is the one the file was then.
        for (const fs::version_entry& v : vs)
            if (v.mtime_ms <= at_ms)
            {
                if (v.deleted)
                    break;
                fs::node n;
                n.err      = fs::fs_err::ok;
                n.size     = v.size;
                n.mtime_ms = v.mtime_ms;
                n.etag     = v.etag;
                n.file_id  = default_file_id(s.bucket, key);
                cb(fs::fs_err::ok, v, n);
                return;
            }
        cb(fs::fs_err::not_found, {}, {});
    });
}

void storage_backing::read_version(const fs::who& w, const fs::share& s, std::string key, std::string version_id,
                                   uint64_t off, uint32_t len, char* dst, std::function<void(fs::fs_err, uint32_t)> cb)
{
    auto c = judge(w, s);
    m_run.m_store.open_version(s.bucket, key, version_id, 0, [this, w, c, s, key, version_id, off, len, dst, cb](open_result o)
    {
        if (o.status != st::ok)
        {
            if (o.fd >= 0)
                m_run.m_loop.close_fd(o.fd);
            // One of a name the file had before a rename is kept under that name: found through the file's versions,
            // and read from there.
            if (o.status == st::no_such_version || o.status == st::no_such_key)
            {
                versions(w, s, key, [this, w, s, version_id, off, len, dst, cb, st0 = o.status](
                             fs::fs_err e, std::vector<fs::version_entry> vs)
                {
                    const auto it = std::find_if(vs.begin(), vs.end(), [&](const fs::version_entry& v)
                    {
                        return v.id == version_id && !v.key.empty();
                    });
                    if (e != fs::fs_err::ok || it == vs.end())
                        cb(e != fs::fs_err::ok ? e : err_of(st0), 0);
                    else
                        read_version(w, s, it->key, version_id, off, len, dst, cb);
                });
                return;
            }
            cb(err_of(o.status), 0);
            return;
        }
        const bool held = !storage_run::av_admits(*c) && !storage_run::av_found(o.meta).empty();
        if (held || !m_run.app_allowed(c, "GET", s.bucket, key, "versionId", &o.meta))
        {
            if (o.fd >= 0)
                m_run.m_loop.close_fd(o.fd);
            cb(held ? fs::fs_err::virus : fs::fs_err::access, 0);
            return;
        }
        if (is_encrypted(o.meta) || is_compressed(o.meta) || is_tiered(o.meta))
        {
            const bool tier = is_tiered(o.meta);
            storage_staging::read_decoded(m_run, tier ? -1 : o.fd, o.data_off, o.meta, off, len, dst, cb);
            if (tier && o.fd >= 0)
                m_run.m_loop.close_fd(o.fd);
            return;
        }
        if (off >= o.meta.size)
        {
            m_run.m_loop.close_fd(o.fd);
            cb(fs::fs_err::ok, 0);
            return;
        }
        const uint32_t n = static_cast<uint32_t>(std::min<uint64_t>(len, o.meta.size - off));
        const int fd = o.fd;
        if (!m_run.m_io.pread(fd, dst, n, o.data_off + off, [this, fd, cb](int64_t r)
            {
                m_run.m_loop.close_fd(fd);
                cb(r < 0 ? fs::fs_err::io : fs::fs_err::ok, r < 0 ? 0 : static_cast<uint32_t>(r));
            }))
        {
            m_run.m_loop.close_fd(fd);
            cb(fs::fs_err::io, 0);
        }
    });
}

void storage_backing::trash_as(std::shared_ptr<conn> c, std::string bucket, std::string prefix, size_t max,
                               std::function<void(fs::fs_err, std::vector<trashed>)> cb)
{
    if (!m_run.app_allowed(c, "GET", bucket, {}, "versions"))
    {
        cb(fs::fs_err::access, {});
        return;
    }
    struct state
    {
        std::vector<trashed> out;
        bool open{false};
    };
    auto stt = std::make_shared<state>();
    auto wk = std::make_shared<version_walk>();
    wk->bucket = std::move(bucket);
    wk->q.prefix = std::move(prefix);
    wk->limit = 4 * max + 1000;
    wk->each = [stt, max](const version_item& it)
    {
        if (it.prefix)
            return true;
        if (it.latest)
        {
            stt->open = in_trash(it.meta);
            if (stt->open)
            {
                if (stt->out.size() >= max)
                    return false;
                stt->out.push_back({it.key, it.meta.mtime_ms, 0, {}});
            }
            return true;
        }
        // The first version behind the markers is what a restore brings back.
        if (stt->open && it.key == stt->out.back().key && !is_delete_marker(it.meta))
        {
            stt->out.back().size = it.meta.size;
            stt->out.back().version_id = std::string(version_id_of(it.meta));
            stt->open = false;
        }
        return true;
    };
    wk->done = [stt, cb](st r) { cb(err_of(r), std::move(stt->out)); };
    walk_versions(m_run, wk);
}

void storage_backing::restore_trashed_as(std::shared_ptr<conn> c, std::string bucket, std::string key,
                                         std::function<void(fs::fs_err)> cb)
{
    if (!m_run.app_allowed(c, "DELETE", bucket, key, "versionId"))
    {
        cb(fs::fs_err::access);
        return;
    }
    // The markers in front of the file's newest version, newest first; the key sorts first among those it is a
    // prefix of, so its versions lead the walk.
    struct state
    {
        std::vector<std::string> markers;
        bool trashed{false}, done{false};
    };
    auto stt = std::make_shared<state>();
    auto wk = std::make_shared<version_walk>();
    wk->bucket = bucket;
    wk->q.prefix = key;
    wk->limit = 10000;
    wk->each = [stt, key](const version_item& it)
    {
        if (it.prefix || it.key != key)
            return it.key < key || it.prefix;
        if (it.latest)
            stt->trashed = in_trash(it.meta);
        if (!stt->trashed || stt->done)
            return false;
        if (is_delete_marker(it.meta))
            stt->markers.push_back(std::string(version_id_of(it.meta)));
        else
            stt->done = true;
        return !stt->done;
    };
    wk->done = [this, stt, bucket, key, cb](st r)
    {
        if (r != st::ok || !stt->trashed)
        {
            cb(r != st::ok ? err_of(r) : fs::fs_err::not_found);
            return;
        }
        // Oldest marker first, so the file is in the trash until the last of them is gone.
        auto next = std::make_shared<std::function<void()>>();
        std::weak_ptr<std::function<void()>> wnext = next;
        *next = [this, stt, bucket, key, cb, wnext]()
        {
            auto self = wnext.lock();
            if (stt->markers.empty())
            {
                cb(fs::fs_err::ok);
                return;
            }
            const std::string id = stt->markers.back();
            stt->markers.pop_back();
            m_run.m_store.remove_version(bucket, key, id, [cb, self](remove_result rr)
            {
                if (rr.status != st::ok)
                    cb(err_of(rr.status));
                else if (self)
                    (*self)();
            });
        };
        (*next)();
    };
    walk_versions(m_run, wk);
}

void storage_backing::removed(const fs::who& w, const fs::share& s, std::string folder,
                              std::function<void(fs::fs_err, std::vector<std::pair<std::string, fs::version_entry>>)> cb)
{
    auto c = judge(w, s);
    if (folder.empty())
        folder = s.prefix;
    if (!m_run.app_allowed(c, "GET", s.bucket, folder, "versions"))
    {
        cb(fs::fs_err::access, {});
        return;
    }
    // A key whose newest version is a delete marker, with the version behind it (what a restore brings back).
    struct state
    {
        std::vector<std::pair<std::string, fs::version_entry>> out;
        std::string key;
        bool deleted{false};
    };
    auto stt = std::make_shared<state>();
    auto wk = std::make_shared<version_walk>();
    wk->bucket = s.bucket;
    wk->q.prefix = folder;
    wk->q.delimiter = "/";
    wk->limit = 100000;
    wk->each = [stt](const version_item& it)
    {
        if (it.prefix)
        {
            stt->out.emplace_back(it.key, fs::version_entry{});
            return stt->out.size() < 10000;
        }
        if (it.latest)
        {
            stt->key = it.key;
            stt->deleted = in_trash(it.meta);
            return true;
        }
        if (stt->deleted && it.key == stt->key && !is_delete_marker(it.meta))
        {
            stt->out.emplace_back(it.key, version_of_item(it));
            stt->deleted = false;
        }
        return stt->out.size() < 10000;
    };
    wk->done = [stt, cb](st r) { cb(err_of(r), std::move(stt->out)); };
    walk_versions(m_run, wk);
}

void storage_backing::rights(const fs::who& w, const fs::share& s, std::string key,
                             std::function<void(fs::fs_err, fs::rights_view)> cb)
{
    auto c = judge(w, s);
    fs::rights_view v;
    v.owner = std::string(m_run.m_store.bucket_owner(s.bucket));
    if (!c->anonymous && c->user)
        v.caller = c->user->id;
    if (m_run.app_allowed(c, "GET", s.bucket, key))
        v.caller_grants |= fs::grant_read;
    if (m_run.app_allowed(c, "PUT", s.bucket, key) && m_run.app_allowed(c, "DELETE", s.bucket, key))
        v.caller_grants |= fs::grant_write;
    if ((c->user && c->user->id == v.owner) || (c->share_grants & fs::grant_admin))
        v.caller_grants |= fs::grant_admin;
    if (const share_set* file = m_run.current_shares())
        for (const share_rule& r : file->shares)
            if (r.name == s.name)
            {
                const auto add = [&v](const std::vector<std::string>& who, uint8_t g)
                {
                    for (const std::string& n : who)
                        v.named.emplace_back(n, g);
                };
                add(r.read, fs::grant_read);
                add(r.write, fs::grant_read | fs::grant_write);
                add(r.admin, fs::grant_read | fs::grant_write | fs::grant_admin);
                break;
            }
    cb(fs::fs_err::ok, std::move(v));
}

void storage_backing::allocated(const fs::who& w, const fs::share& s, std::string key, uint64_t off, uint64_t len,
                                std::function<void(fs::fs_err, std::vector<std::pair<uint64_t, uint64_t>>)> cb)
{
    auto c = judge(w, s);
    m_run.m_store.open_object(s.bucket, key, 0, [this, c, s, key, off, len, cb](open_result o)
    {
        const auto done = [this, &o](fs::fs_err e, std::vector<std::pair<uint64_t, uint64_t>> v,
                                     const std::function<void(fs::fs_err, std::vector<std::pair<uint64_t, uint64_t>>)>& f)
        {
            if (o.fd >= 0)
                m_run.m_loop.close_fd(o.fd);
            f(e, std::move(v));
        };
        if (o.status != st::ok)
        {
            done(err_of(o.status), {}, cb);
            return;
        }
        if (!m_run.app_allowed(c, "GET", s.bucket, key, {}, &o.meta))
        {
            done(fs::fs_err::access, {}, cb);
            return;
        }
        // Another open of the key on this shard writing it: its holes are the file's until its commit, as its bytes
        // are to a read (xfstests generic/255 and 316 over cifs, which asks through another open than the one that
        // punched: the object before the punch had none).
        if (const auto live = std::static_pointer_cast<storage_staging>(m_run.live_staging(s.bucket, key));
            live && !live->settled() && !live->overtaken_by(o.meta))
        {
            if (o.fd >= 0)
                m_run.m_loop.close_fd(o.fd);
            live->allocated(off, len, cb);
            return;
        }
        // An object stored as it reads: its file's holes are its own.
        std::vector<std::pair<uint64_t, uint64_t>> out;
        const uint64_t end = off < o.meta.size ? off + std::min(len, o.meta.size - off) : off;
        if (o.fd < 0 || is_encrypted(o.meta) || is_compressed(o.meta) || is_tiered(o.meta) ||
            !data_ranges(o.fd, o.data_off, o.data_off + off, o.data_off + end, out))
        {
            done(fs::fs_err::not_supported, {}, cb);
            return;
        }
        done(fs::fs_err::ok, std::move(out), cb);
    });
}

void storage_backing::purge(const fs::who& w, const fs::share& s, std::string key, std::function<void(fs::fs_err)> cb)
{
    auto c = judge(w, s);
    if (!m_run.app_allowed(c, "DELETE", s.bucket, key, "versionId"))
    {
        cb(fs::fs_err::access);
        return;
    }
    versions(w, s, key, [this, s, key, cb](fs::fs_err e, std::vector<fs::version_entry> vs)
    {
        if (e != fs::fs_err::ok || vs.empty() || !vs.front().deleted)
        {
            cb(e != fs::fs_err::ok ? e : fs::fs_err::not_found);
            return;
        }
        // Oldest first, the delete marker last: a purge cut short leaves the file in the recycle view, never back.
        auto ids = std::make_shared<std::vector<std::string>>();
        for (const fs::version_entry& v : vs)
            ids->push_back(v.id);
        auto next = std::make_shared<std::function<void()>>();
        std::weak_ptr<std::function<void()>> wnext = next;
        *next = [this, s, key, ids, cb, wnext]()
        {
            auto self = wnext.lock();
            if (ids->empty())
            {
                cb(fs::fs_err::ok);
                return;
            }
            const std::string id = ids->back();
            ids->pop_back();
            m_run.m_store.remove_version(s.bucket, key, id, [cb, self](remove_result rr)
            {
                if (rr.status != st::ok && rr.status != st::no_such_version)
                    cb(err_of(rr.status));
                else if (self)
                    (*self)();
            });
        };
        (*next)();
    });
}

void storage_backing::list_at(const fs::who& w, const fs::share& s, std::string folder, int64_t at_ms, size_t max,
                              std::function<void(fs::fs_err, std::vector<fs::entry>)> cb)
{
    auto c = judge(w, s);
    if (folder.empty())
        folder = s.prefix;
    if (!m_run.app_lists(c, s.bucket, folder, true) || !m_run.app_allowed(c, "GET", s.bucket, folder, "versions"))
    {
        cb(fs::fs_err::access, {});
        return;
    }
    // A key's versions come newest first: the first made at or before the time decides it, the rest are passed by.
    struct state
    {
        std::vector<fs::entry> out;
        std::string decided;
    };
    auto stt = std::make_shared<state>();
    auto wk = std::make_shared<version_walk>();
    wk->bucket = s.bucket;
    wk->q.prefix = folder;
    wk->q.delimiter = "/";
    wk->limit = 200000;
    const std::string bucket = s.bucket;
    wk->each = [stt, folder, at_ms, max, bucket](const version_item& it)
    {
        if (it.prefix)
        {
            fs::entry e;
            e.name = it.key.substr(folder.size(), it.key.size() - folder.size() - 1);
            e.n.err = fs::fs_err::ok;
            e.n.directory = true;
            e.n.file_id = default_file_id(bucket, it.key);
            if (!e.name.empty())
                stt->out.push_back(std::move(e));
            return stt->out.size() < max;
        }
        if (it.key == folder || it.key == stt->decided || it.meta.mtime_ms > at_ms)
            return true;
        stt->decided = it.key;
        if (is_delete_marker(it.meta))
            return true;
        fs::entry e;
        e.name = it.key.substr(folder.size());
        e.n = file_node(bucket, it.key, it.meta);
        stt->out.push_back(std::move(e));
        return stt->out.size() < max;
    };
    wk->done = [stt, cb](st r) { cb(err_of(r), std::move(stt->out)); };
    walk_versions(m_run, wk);
}

void storage_backing::restore(const fs::who& w, const fs::share& s, std::string key, std::string version_id,
                              std::function<void(fs::fs_err)> cb)
{
    auto c = judge(w, s);
    if (!m_run.app_allowed(c, "PUT", s.bucket, key) || !m_run.app_allowed(c, "GET", s.bucket, key, "versionId"))
    {
        cb(fs::fs_err::access);
        return;
    }
    versions(w, s, key, [this, c, s, key, version_id, cb](fs::fs_err e, std::vector<fs::version_entry> vs)
    {
        if (e != fs::fs_err::ok)
        {
            cb(e);
            return;
        }
        const auto want = std::find_if(vs.begin(), vs.end(), [&](const fs::version_entry& v) { return v.id == version_id; });
        if (want == vs.end() || want->deleted)
        {
            cb(fs::fs_err::not_found);
            return;
        }
        // Only delete markers in front of it: they are taken away, and it is the latest again as it was.
        if (std::all_of(vs.begin(), want, [](const fs::version_entry& v) { return v.deleted; }) && want != vs.begin())
        {
            if (!m_run.app_allowed(c, "DELETE", s.bucket, key, "versionId"))
            {
                cb(fs::fs_err::access);
                return;
            }
            auto markers = std::make_shared<std::vector<std::string>>();
            for (auto it = vs.begin(); it != want; ++it)
                markers->push_back(it->id);
            auto next = std::make_shared<std::function<void()>>();
            std::weak_ptr<std::function<void()>> wnext = next;
            *next = [this, s, key, markers, cb, wnext]()
            {
                auto self = wnext.lock();
                if (markers->empty())
                {
                    cb(fs::fs_err::ok);
                    return;
                }
                const std::string id = markers->back();
                markers->pop_back();
                m_run.m_store.remove_version(s.bucket, key, id, [cb, self](remove_result rr)
                {
                    if (rr.status != st::ok)
                        cb(err_of(rr.status));
                    else if (self)
                        (*self)();
                });
            };
            (*next)();
            return;
        }
        if (want == vs.begin())
        {
            cb(fs::fs_err::ok);
            return;
        }
        // Otherwise its bytes, a new latest version, as an S3 CopyObject of it would make.
        object_meta meta;
        m_run.m_store.copy(s.bucket, want->key.empty() ? key : want->key, version_id, s.bucket, key, std::move(meta),
                           checksum_algo::none,
                           [this, s, key, cb](put_result pr)
        {
            if (pr.status == st::ok)
                m_run.notify_put(s.bucket, key, pr.meta);
            cb(err_of(pr.status));
        }, m_run.origin_of(*c));
    });
}

// The fs part of `key` read, changed by `edit` and written back, unless it is the same: what set_basics and set_written
// share. A staging of the key on this shard (the file is being written) commits the change too, and a change of the
// attributes is audited -- one of the times alone, which every save makes, is not.
void storage_backing::edit_fs(const fs::who& w, const fs::share& s, std::string key, std::shared_ptr<conn> c,
                              std::function<void(decoded_header::fs_fields&)> edit, std::function<void(fs::fs_err)> cb)
{
    m_run.m_store.open_object(s.bucket, key, 0, [this, w, s, key, c, edit = std::move(edit), cb](open_result o)
    {
        if (o.fd >= 0)
            m_run.m_loop.close_fd(o.fd);
        // A file being written with no object yet (show_open): its staging takes the change, which its commit writes.
        const auto stg = o.status == st::no_such_key
                             ? std::static_pointer_cast<storage_staging>(m_run.live_staging(s.bucket, key))
                             : nullptr;
        if (o.status != st::ok && !stg)
        {
            cb(err_of(o.status));
            return;
        }
        decoded_header::fs_fields fs = stg ? stg->fs_now() : o.fs;
        const decoded_header::fs_fields before = fs;
        edit(fs);
        if (encode_fs_part(fs) == encode_fs_part(before))
        {
            cb(fs::fs_err::ok);
            return;
        }
        if (stg)
        {
            stg->take_fs(fs);
            cb(fs::fs_err::ok);
            return;
        }
        header_change ch;
        ch.what  = header_change::kind::fs;
        ch.value = encode_fs_part(fs);
        ch.who   = m_run.origin_of(*c);
        if (const auto live = std::static_pointer_cast<storage_staging>(m_run.live_staging(s.bucket, key)))
            live->take_fs(fs);
        const bool attributes = fs.attrs != before.attrs || fs.has_attrs != before.has_attrs;
        m_run.m_store.change_header(s.bucket, key, {}, std::move(ch), [this, w, s, key, attributes, attrs = fs.attrs, cb](st r, std::string)
        {
            const fs::fs_err e = r == st::metadata_too_large ? fs::fs_err::too_large : err_of(r);
            // A file's attributes and times are in its folder's listing: the folder's leases are broken, but for the
            // changer's own (smbtorture smb2.dirlease.setdos, setbtime, ...).
            if (e == fs::fs_err::ok)
            {
                m_run.fs_attrs_changed(s.bucket, key);
                m_run.fs_folder_touched(s.bucket, key, w.parent_lease, fs::break_cause::setinfo, fs::break_proto_of(w.protocol));
            }
            if (attributes && s.audit)
            {
                char hex[11];
                std::snprintf(hex, sizeof hex, "0x%08x", attrs);
                fs::audit_record ar;
                ar.action = "attributes";
                ar.share = s.name;
                ar.bucket = s.bucket;
                ar.key = key;
                ar.result = fs::name_of(e);
                ar.detail = hex;
                m_run.audit(w, std::move(ar));
            }
            cb(e);
        });
    });
}

void storage_backing::set_basics(const fs::who& w, const fs::share& s, std::string key, const fs::time_set& t,
                                 bool set_attrs, uint32_t attrs, std::function<void(fs::fs_err)> cb)
{
    auto c = judge(w, s);
    if (!m_run.app_allowed(c, "PUT", s.bucket, key))
    {
        cb(fs::fs_err::access);
        return;
    }
    edit_fs(w, s, std::move(key), c, [t, set_attrs, attrs](decoded_header::fs_fields& fs)
    {
        apply_time_set(fs, t);
        if (set_attrs)
        {
            fs.attrs = attrs;
            fs.has_attrs = true;
        }
    }, std::move(cb));
}

void storage_backing::set_written(const fs::who& w, const fs::share& s, std::string key, int64_t written_ft,
                                  uint8_t written_sub, std::function<void(fs::fs_err)> cb)
{
    auto c = judge(w, s);
    if (!m_run.app_allowed(c, "PUT", s.bucket, key))
    {
        cb(fs::fs_err::access);
        return;
    }
    // The object's x-amz-meta-mtime, as rclone writes it, which every protocol shows as the file's modify time. A file
    // being written takes it into its commit (its bytes are not the object's yet) and keeps it past its writes on this
    // open, as NTFS keeps a time a handle set; one that is not has it written into its header.
    const auto live = std::static_pointer_cast<storage_staging>(m_run.live_staging(s.bucket, key));
    if (live)
        live->take_mtime(written_ft, written_sub);
    header_change ch;
    ch.what  = header_change::kind::meta;
    ch.value = std::string(mtime_meta_name) + '\0' + mtime_meta_value_of_filetime(written_ft, written_sub);
    ch.who   = m_run.origin_of(*c);
    m_run.m_store.change_header(s.bucket, key, {}, std::move(ch),
                                [this, bucket = s.bucket, key, live, cb, parent = w.parent_lease, proto = fs::break_proto_of(w.protocol)](st r, std::string)
    {
        if (r == st::ok)
        {
            m_run.fs_attrs_changed(bucket, key);
            m_run.fs_folder_touched(bucket, key, parent, fs::break_cause::setinfo, proto);
        }
        // A file made here and not committed yet has no object for the header: its staging holds the time.
        if (live && r == st::no_such_key)
            cb(fs::fs_err::ok);
        else
            cb(r == st::metadata_too_large ? fs::fs_err::too_large : err_of(r));
    });
}

void storage_backing::folder_changed(const fs::who& w, const fs::share& s, const std::string& key,
                                     fs::break_cause cause)
{
    m_run.fs_folder_touched(s.bucket, key, w.parent_lease, cause, fs::break_proto_of(w.protocol));
}

void storage_backing::set_times(const fs::who& w, const fs::share& s, std::string key, const fs::time_set& t,
                                std::function<void(fs::fs_err)> cb)
{
    // A node of a cluster sends the fs part and the write time on as the two changes every version of it takes.
    if (m_run.m_store.mirror())
    {
        fs::backing::set_times(w, s, std::move(key), t, std::move(cb));
        return;
    }
    auto c = judge(w, s);
    if (!m_run.app_allowed(c, "PUT", s.bucket, key))
    {
        cb(fs::fs_err::access);
        return;
    }
    // One change of the header's slot for all of them, its fs part as the header has it, where set_basics read the
    // header first and set_written made a second change (rclone's SETSTAT after every upload: 3 opens, 3 reads and
    // 2 writes of the header). A file being written takes them into its commit too.
    const auto live = std::static_pointer_cast<storage_staging>(m_run.live_staging(s.bucket, key));
    if (live)
    {
        live->take_times(t);
        if (t.has(fs::time_written))
            live->take_mtime(t.written_ft, t.written_sub);
    }
    header_change ch;
    ch.what  = header_change::kind::times;
    ch.value = times_change_value(t);
    ch.who   = m_run.origin_of(*c);
    // An SFTP client's SETSTAT (rclone's after every upload) shares the sync its close waited for: written without its
    // own fsync, answered once a group sync begun after it is done (closes_share_syncs) -- still on the disk first.
    const bool grouped = w.protocol == "sftp" && closes_share_syncs();
    ch.who.until_flush = grouped;
    m_run.m_store.change_header(s.bucket, key, {}, std::move(ch),
        [this, w, s, key, t, live, grouped, cb](st r, std::string)
    {
        if (r == st::ok)
            m_run.fs_folder_touched(s.bucket, key, w.parent_lease, fs::break_cause::setinfo, fs::break_proto_of(w.protocol));
        if (r == st::ok && grouped)
        {
            sync_names(cb);
            return;
        }
        // A file made here and not committed yet has no object for the header: its staging holds the times.
        if (live && r == st::no_such_key)
            cb(fs::fs_err::ok);
        // No room in the slot for them together: the two changes they stand for, each with its own way.
        else if (r == st::metadata_too_large)
            fs::backing::set_times(w, s, key, t, cb);
        else
            cb(err_of(r));
    });
}

void storage_backing::set_posix(const fs::who& w, const fs::share& s, std::string key, bool set_mode, uint32_t mode,
                                bool set_owner, uint32_t uid, uint32_t gid, std::function<void(fs::fs_err)> cb)
{
    auto c = judge(w, s);
    if (!m_run.app_allowed(c, "PUT", s.bucket, key))
    {
        cb(fs::fs_err::access);
        return;
    }
    m_run.m_store.open_object(s.bucket, key, 0, [this, c, s, key, set_mode, mode, set_owner, uid, gid, cb](open_result o)
    {
        if (o.fd >= 0)
            m_run.m_loop.close_fd(o.fd);
        // A file being written with no object yet (show_open): its staging takes the change, which its commit writes.
        const auto stg = o.status == st::no_such_key
                             ? std::static_pointer_cast<storage_staging>(m_run.live_staging(s.bucket, key))
                             : nullptr;
        if (o.status != st::ok && !stg)
        {
            cb(err_of(o.status));
            return;
        }
        decoded_header::fs_fields fs = stg ? stg->fs_now() : o.fs;
        const decoded_header::fs_fields before = fs;
        // A mode set alone keeps the owner it had (none: the default owner's 1000), and an owner set alone the mode.
        if (!fs.has_posix)
        {
            fs.mode = 0;
            fs.uid = fs.gid = 1000;
        }
        if (set_mode)
            fs.mode = mode & 07777;
        if (set_owner)
        {
            fs.uid = uid;
            fs.gid = gid;
        }
        fs.has_posix = true;
        if (fs.has_posix == before.has_posix && fs.mode == before.mode && fs.uid == before.uid && fs.gid == before.gid)
        {
            cb(fs::fs_err::ok);
            return;
        }
        if (stg)
        {
            stg->take_fs(fs);
            cb(fs::fs_err::ok);
            return;
        }
        header_change ch;
        ch.what  = header_change::kind::fs;
        ch.value = encode_fs_part(fs);
        ch.who   = m_run.origin_of(*c);
        if (const auto live = std::static_pointer_cast<storage_staging>(m_run.live_staging(s.bucket, key)))
            live->take_fs(fs);
        m_run.m_store.change_header(s.bucket, key, {}, std::move(ch), [cb](st r, std::string)
        {
            cb(r == st::metadata_too_large ? fs::fs_err::too_large : err_of(r));
        });
    });
}

void storage_backing::set_link(const fs::who& w, const fs::share& s, std::string key, std::string target,
                               std::function<void(fs::fs_err)> cb)
{
    auto c = judge(w, s);
    if (!m_run.app_allowed(c, "PUT", s.bucket, key) || target.size() > 4096)
    {
        cb(target.size() > 4096 ? fs::fs_err::too_long : fs::fs_err::access);
        return;
    }
    m_run.m_store.open_object(s.bucket, key, 0, [this, c, s, key, target = std::move(target), cb](open_result o) mutable
    {
        if (o.fd >= 0)
            m_run.m_loop.close_fd(o.fd);
        if (o.status != st::ok)
        {
            cb(err_of(o.status));
            return;
        }
        decoded_header::fs_fields fs = o.fs;
        if (fs.link == target)
        {
            cb(fs::fs_err::ok);
            return;
        }
        fs.link = std::move(target);
        header_change ch;
        ch.what  = header_change::kind::fs;
        ch.value = encode_fs_part(fs);
        ch.who   = m_run.origin_of(*c);
        if (const auto live = std::static_pointer_cast<storage_staging>(m_run.live_staging(s.bucket, key)))
            live->take_fs(fs);
        m_run.m_store.change_header(s.bucket, key, {}, std::move(ch), [cb](st r, std::string)
        {
            cb(r == st::metadata_too_large ? fs::fs_err::too_large : err_of(r));
        });
    });
}

// ─── Extended attributes and named streams (fs_xattr) ───────────────────────

namespace
{
// x-amz-meta-mtime is the file's modify time as rclone writes it (every protocol shows it as the time): no extended
// attribute of the file's, so neither listed as one nor set as one (xfstests generic/020, 337, 377 listed user.mtime).
bool xattr_reserved(std::string_view name)
{
    return name.size() == 5 && std::equal(name.begin(), name.end(), "mtime", [](char a, char b) {
               return std::tolower(static_cast<unsigned char>(a)) == b;
           });
}
bool same_name_nocase(std::string_view a, std::string_view b)
{
    return a.size() == b.size() && std::equal(a.begin(), a.end(), b.begin(), [](char x, char y) {
               return std::tolower(static_cast<unsigned char>(x)) == std::tolower(static_cast<unsigned char>(y));
           });
}

// A value as an HTTP header holds it: itself where it is text a header can carry (no control character but a tab),
// else the marker and its base64 -- a value of zeros (xfstests generic/417), a binary one a Linux client set. A text
// value that begins with the marker is encoded too, so the marker always means one.
std::string xattr_value_out(std::string_view v)
{
    const bool text = !v.starts_with(xattr_b64_marker) &&
                      std::none_of(v.begin(), v.end(), [](char ch)
                      {
                          const auto u = static_cast<unsigned char>(ch);
                          return (u < 0x20 && u != '\t') || u == 0x7f;
                      });
    return text ? std::string(v) : std::string(xattr_b64_marker) + base64::encode(v);
}
// The value a header's is; one with the marker that does not decode is taken as it is.
std::string xattr_value_in(std::string_view v)
{
    std::string out;
    if (v.starts_with(xattr_b64_marker) && base64::decode(v.substr(xattr_b64_marker.size()), out))
        return out;
    return std::string(v);
}

// The attributes past the header's room (S3's 2 KB of user metadata), in the file's stream xattr_stream: each a name
// and its value, as they were set. Empty for a stream that does not read as such.
using xattr_list = std::vector<std::pair<std::string, std::string>>;
// The bytes of user metadata a file's header holds extended attributes in, of S3's 2 KB: the rest of its room is its
// file fields' (attributes, times, small streams), which a header full of metadata had none left for, so a rename of
// a file with a hundred attributes was refused.
constexpr size_t xattr_header_budget = 1024;
xattr_list xattr_stream_in(std::string_view data)
{
    xattr_list out;
    bytes::reader r(data);
    std::string n, v;
    while (r.left() > 0)
    {
        if (!r.bytes(n, 255) || !r.bytes(v, object_store::stream_max_bytes))
            return {};
        out.emplace_back(std::move(n), std::move(v));
    }
    return out;
}
std::string xattr_stream_out(const xattr_list& l)
{
    bytes::writer w;
    for (const auto& [n, v] : l)
    {
        w.bytes(n);
        w.bytes(v);
    }
    return w.take();
}
}   // namespace

void storage_backing::xattrs(const fs::who& w, const fs::share& s, std::string key,
                             std::function<void(fs::fs_err, std::vector<std::pair<std::string, std::string>>)> cb)
{
    auto c = judge(w, s);
    m_run.m_store.stat_object(s.bucket, key, [this, c, s, key, cb](st r, const object_meta& m)
    {
        if (r != st::ok)
        {
            cb(err_of(r), {});
            return;
        }
        if (!m_run.app_allowed(c, "GET", s.bucket, key, {}, &m))
        {
            cb(fs::fs_err::access, {});
            return;
        }
        xattr_list out;
        for (const auto& [n, v] : m.extra)
            if (n.starts_with("x-amz-meta-") && n.size() > 11 && !xattr_reserved(std::string_view(n).substr(11)))
                out.emplace_back(n.substr(11), xattr_value_in(v));
        // And those past the header's room, in the file's stream.
        m_run.m_store.stream_read(s.bucket, file_id_of(m, s.bucket, key), std::string(xattr_stream),
                                  [out = std::move(out), cb](st r2, std::string data) mutable
        {
            if (r2 == st::ok)
                for (auto& e : xattr_stream_in(data))
                    out.push_back(std::move(e));
            cb(fs::fs_err::ok, std::move(out));
        });
    });
}

void storage_backing::set_xattr(const fs::who& w, const fs::share& s, std::string key, std::string name,
                                std::string value, std::function<void(fs::fs_err)> cb)
{
    // A name as S3 metadata takes it: no NUL, no control character, no ':' or space (an HTTP header's name).
    const bool named = !name.empty() && name.size() <= 255 &&
                       std::all_of(name.begin(), name.end(), [](char ch)
                       {
                           const auto u = static_cast<unsigned char>(ch);
                           return u > 0x20 && u != 0x7f && ch != ':';
                       });
    if (!named || xattr_reserved(name))
    {
        cb(fs::fs_err::name_invalid);
        return;
    }
    if (value.size() > object_store::stream_max_bytes)
    {
        cb(fs::fs_err::too_large);
        return;
    }
    auto c = judge(w, s);
    if (!m_run.app_allowed(c, "PUT", s.bucket, key))
    {
        cb(fs::fs_err::access);
        return;
    }
    // The name as it was given (a Linux client's xattrs keep their case, xfstests generic/337), one entry a name
    // whatever its case, as SMB's EAs are: one spelled otherwise goes first, from the header and from the stream.
    // An SMB client's EA: durable at its FLUSH, its header's sync the group's (generic/417's many files).
    const bool until = w.protocol == "smb" && names_until_flush();
    m_run.m_store.stat_object(s.bucket, key, [this, c, s, key, name, value, until, cb](st r0,
                                                                                      const object_meta& m) mutable
    {
        if (r0 != st::ok)
        {
            // A file being written with no object yet: its staging takes the entry (set_xattr_now).
            set_xattr_now(c, s, std::move(key), std::move(name), std::move(value), 0, true, until, std::move(cb));
            return;
        }
        std::string other;
        for (const auto& [n, v] : m.extra)
            if (n.starts_with("x-amz-meta-") && n.size() > 11 && n.compare(11, std::string::npos, name) != 0 &&
                same_name_nocase(std::string_view(n).substr(11), name))
                other = n.substr(11);
        const uint64_t fid = file_id_of(m, s.bucket, key);
        // Whether it fits the header's share of the room, the entry it replaces (any spelling) left out.
        size_t used = 0;
        for (const auto& [n, v] : m.extra)
            if (n.starts_with("x-amz-meta-") && !same_name_nocase(std::string_view(n).substr(11), name))
                used += n.size() - 11 + v.size();
        const bool room = used + name.size() + xattr_value_out(value).size() <= xattr_header_budget;
        const auto header_done = [this, c, s, key, name, value, fid, room, until, cb]()
        {
            set_xattr_now(c, s, key, name, value, fid, room, until, cb);
        };
        if (other.empty())
        {
            header_done();
            return;
        }
        header_change gone;
        gone.what  = header_change::kind::meta;
        gone.value = other;
        gone.who   = m_run.origin_of(*c);
        gone.who.until_flush = until;
        m_run.m_store.change_header(s.bucket, key, {}, std::move(gone),
                                    [header_done](st, std::string) { header_done(); });
    });
}

void storage_backing::set_xattr_now(std::shared_ptr<conn> c, const fs::share& s, std::string key, std::string name,
                                    std::string value, uint64_t fid, bool room, bool until_flush,
                                    std::function<void(fs::fs_err)> cb)
{
    // The stream first: the name, spelled any way, leaves it; it goes back in only when the header has no room.
    const auto in_stream = [this, s, name, fid](const std::string* put, std::function<void(fs::fs_err)> then)
    {
        if (!fid)
        {
            then(put ? fs::fs_err::too_large : fs::fs_err::ok);
            return;
        }
        m_run.m_store.stream_read(s.bucket, fid, std::string(xattr_stream),
            [this, s, name, fid, put = put ? std::optional<std::string>(*put) : std::nullopt, then](st r,
                                                                                                std::string data)
        {
            xattr_list l = r == st::ok ? xattr_stream_in(data) : xattr_list{};
            const size_t before = l.size();
            std::erase_if(l, [&name](const auto& e) { return same_name_nocase(e.first, name); });
            if (!put && l.size() == before)
            {
                then(fs::fs_err::ok);
                return;
            }
            if (put)
                l.emplace_back(name, *put);
            const auto done = [then](st r2) { then(r2 == st::ok || r2 == st::no_such_key ? fs::fs_err::ok
                                                   : r2 == st::too_large ? fs::fs_err::too_large : err_of(r2)); };
            if (l.empty())
                m_run.m_store.stream_remove(s.bucket, fid, std::string(xattr_stream), done);
            else
                m_run.m_store.stream_write(s.bucket, fid, std::string(xattr_stream), xattr_stream_out(l), done);
        });
    };
    in_stream(nullptr, [this, c, s, key, name, value, room, until_flush, in_stream, cb](fs::fs_err se)
    {
        if (se != fs::fs_err::ok)
        {
            cb(se);
            return;
        }
        header_change ch;
        ch.what  = header_change::kind::meta;
        const std::string out = xattr_value_out(value);
        // One past the header's share goes to the stream, the header's entry of the name taken out.
        ch.value = value.empty() || !room ? name : name + '\0' + out;
        ch.who   = m_run.origin_of(*c);
        ch.who.until_flush = until_flush;
        m_run.m_store.change_header(s.bucket, key, {}, std::move(ch),
                                    [this, c, s, key, name, value, out, room, until_flush, in_stream, cb](st r, std::string)
        {
            if (!room && !value.empty() && (r == st::ok || r == st::metadata_too_large))
            {
                in_stream(&value, cb);
                return;
            }
            // A file being written with no object yet (show_open): its staging takes the entry, which its commit
            // writes.
            if (r == st::no_such_key)
                if (const auto stg = std::static_pointer_cast<storage_staging>(m_run.live_staging(s.bucket, key)))
                {
                    cb(stg->take_user_meta(name, value.empty() ? nullptr : &out) ? fs::fs_err::ok
                                                                                 : fs::fs_err::too_large);
                    return;
                }
            // Past S3's 2 KB of user metadata: the file's stream holds it (xfstests generic/020's hundred and more),
            // and the header none of it.
            if (r == st::metadata_too_large && !value.empty())
            {
                header_change gone;
                gone.what  = header_change::kind::meta;
                gone.value = name;
                gone.who   = m_run.origin_of(*c);
                gone.who.until_flush = until_flush;
                m_run.m_store.change_header(s.bucket, key, {}, std::move(gone),
                                            [value, in_stream, cb](st, std::string)
                {
                    in_stream(&value, cb);
                });
                return;
            }
            cb(err_of(r));
        });
    });
}

void storage_backing::read_stream(const fs::who& w, const fs::share& s, std::string key, std::string name,
                                  std::function<void(fs::fs_err, std::string)> cb)
{
    read_stream_as(judge(w, s), s.bucket, std::move(key), std::move(name), std::move(cb));
}

void storage_backing::read_stream_as(std::shared_ptr<conn> c, std::string bucket, std::string key, std::string name,
                                     std::function<void(fs::fs_err, std::string)> cb)
{
    // The extended attributes' stream is theirs (xattrs), no stream a client opens.
    if (name == xattr_stream)
    {
        cb(fs::fs_err::name_invalid, {});
        return;
    }
    fs::share s;
    s.bucket = std::move(bucket);
    m_run.m_store.stat_object(s.bucket, key, [this, c, s, key, name, cb](st r, const object_meta& m)
    {
        if (r != st::ok)
        {
            cb(err_of(r), {});
            return;
        }
        if (!m_run.app_allowed(c, "GET", s.bucket, key, {}, &m))
        {
            cb(fs::fs_err::access, {});
            return;
        }
        // AFP_AfpInfo and a small Zone.Identifier are kept in the header (its fs part), which the stat just read.
        if (name == header_stream_afp || name == header_stream_zone)
        {
            decoded_header::fs_fields fs;
            if (fs_fields_of(m, fs))
                for (const auto& [n, data] : fs.streams)
                    if (n == name)
                    {
                        cb(fs::fs_err::ok, data);
                        return;
                    }
        }
        m_run.m_store.stream_read(s.bucket, file_id_of(m, s.bucket, key), name, [cb](st r2, std::string data)
        {
            cb(err_of(r2), std::move(data));
        });
    });
}

void storage_backing::write_stream(const fs::who& w, const fs::share& s, std::string key, std::string name,
                                   std::string data, bool remove, std::function<void(fs::fs_err)> cb)
{
    write_stream_as(judge(w, s), s.bucket, std::move(key), std::move(name), std::move(data), remove, std::move(cb));
}

void storage_backing::write_stream_as(std::shared_ptr<conn> c, std::string bucket, std::string key, std::string name,
                                      std::string data, bool remove, std::function<void(fs::fs_err)> cb)
{
    if (name == xattr_stream)
    {
        cb(fs::fs_err::name_invalid);
        return;
    }
    fs::share s;
    s.bucket = std::move(bucket);
    if (!m_run.app_allowed(c, "PUT", s.bucket, key))
    {
        cb(fs::fs_err::access);
        return;
    }
    if (header_stream(name, data.size()))
    {
        // Into the header's fs part, as set_basics writes it; the stream area's copy, from before, goes. The file's id
        // is the index's (a stat), as every other stream call takes it: an open's header gives a renamed file the id
        // of its new name, under which the area's copy is not found.
        m_run.m_store.stat_object(s.bucket, key, [this, c, s, key, name, data = std::move(data), remove, cb](
                                                     st sr, const object_meta& sm) mutable
        {
        if (sr != st::ok)
        {
            cb(err_of(sr));
            return;
        }
        const uint64_t fid = file_id_of(sm, s.bucket, key);
        m_run.m_store.open_object(s.bucket, key, 0, [this, c, s, key, name, fid, data = std::move(data), remove, cb](
                                                        open_result o) mutable
        {
            if (o.fd >= 0)
                m_run.m_loop.close_fd(o.fd);
            if (o.status != st::ok)
            {
                cb(err_of(o.status));
                return;
            }
            decoded_header::fs_fields fs = o.fs;
            erase_if(fs.streams, [&name](const auto& x) { return x.first == name; });
            if (!remove)
                fs.streams.emplace_back(name, std::move(data));
            header_change ch;
            ch.what  = header_change::kind::fs;
            ch.value = encode_fs_part(fs);
            ch.who   = m_run.origin_of(*c);
            if (const auto live = std::static_pointer_cast<storage_staging>(m_run.live_staging(s.bucket, key)))
                live->take_fs(fs);
            m_run.m_store.change_header(s.bucket, key, {}, std::move(ch), [this, s, fid, name, cb](st r, std::string)
            {
                if (r == st::ok)
                    m_run.stream_put(s.bucket, fid, name, {}, true, [](st) {});
                cb(r == st::metadata_too_large ? fs::fs_err::too_large : err_of(r));
            });
        });
        });
        return;
    }
    m_run.m_store.stat_object(s.bucket, key, [this, s, key, name, data = std::move(data), remove, cb](
                                                  st r, const object_meta& m) mutable
    {
        if (r != st::ok)
        {
            cb(err_of(r));
            return;
        }
        const uint64_t fid = file_id_of(m, s.bucket, key);
        const auto put = [this, s, fid, name, remove, cb](std::string bytes)
        {
            if (remove)
                m_run.stream_put(s.bucket, fid, name, {}, true, [cb](st r2) { cb(err_of(r2)); });
            else
                m_run.stream_put(s.bucket, fid, name, std::move(bytes), false, [cb](st r2)
                {
                    cb(r2 == st::too_large ? fs::fs_err::too_large : err_of(r2));
                });
        };
        // A stream that outgrew the header (a Zone.Identifier with its URLs) leaves it: a read looks there first.
        decoded_header::fs_fields fs;
        if ((name == header_stream_afp || name == header_stream_zone) && fs_fields_of(m, fs) &&
            std::any_of(fs.streams.begin(), fs.streams.end(), [&name](const auto& x) { return x.first == name; }))
        {
            erase_if(fs.streams, [&name](const auto& x) { return x.first == name; });
            header_change ch;
            ch.what  = header_change::kind::fs;
            ch.value = encode_fs_part(fs);
            if (const auto live = std::static_pointer_cast<storage_staging>(m_run.live_staging(s.bucket, key)))
                live->take_fs(fs);
            m_run.m_store.change_header(s.bucket, key, {}, std::move(ch),
                                        [put, cb, data = std::move(data)](st r2, std::string) mutable
            {
                if (r2 != st::ok)
                    cb(err_of(r2));
                else
                    put(std::move(data));
            });
            return;
        }
        put(std::move(data));
    });
}

void storage_backing::stream_names(const fs::who& w, const fs::share& s, std::string key,
                                   std::function<void(fs::fs_err, std::vector<std::string>)> cb)
{
    auto c = judge(w, s);
    m_run.m_store.stat_object(s.bucket, key, [this, c, s, key, cb](st r, const object_meta& m)
    {
        if (r != st::ok)
        {
            cb(err_of(r), {});
            return;
        }
        if (!m_run.app_allowed(c, "GET", s.bucket, key, {}, &m))
        {
            cb(fs::fs_err::access, {});
            return;
        }
        std::vector<std::string> held;
        if (decoded_header::fs_fields fs; fs_fields_of(m, fs))
            for (const auto& x : fs.streams)
                held.push_back(x.first);
        m_run.m_store.stream_names(s.bucket, file_id_of(m, s.bucket, key),
                                   [cb, held](st r2, std::vector<std::string> names) mutable
        {
            for (std::string& n : names)
                if (n != xattr_stream && std::find(held.begin(), held.end(), n) == held.end())
                    held.push_back(std::move(n));
            cb(r2 == st::ok || !held.empty() ? fs::fs_err::ok : err_of(r2), std::move(held));
        });
    });
}

void storage_backing::folder_change(const fs::who& w, const fs::share& s, std::string folder,
                                    std::function<void(uint64_t)> cb)
{
    (void)w;
    if (folder.empty())
        folder = s.prefix;
    // Each shard's count of changes under the folder, summed, on top of the latest start among them: a change on
    // any shard adds one, a restart jumps past everything counted before it.
    struct sum_t
    {
        uint64_t count{0};
        uint64_t started{0};
    };
    auto sum = std::make_shared<sum_t>();
    sum->count = m_run.m_store.folder_change_count(s.bucket, folder);
    sum->started = m_run.m_store.started_ms();
    const auto give = [sum, cb]() { cb((sum->started << 20) + sum->count); };
    if (m_run.m_store.shards() <= 1)
    {
        give();
        return;
    }
    bytes::writer q;
    q.bytes(s.bucket);
    q.bytes(folder);
    m_run.node().fs_each("g" + q.take(), [sum](uint32_t, bool ok, std::string_view reply)
    {
        bytes::reader r(reply);
        uint64_t n = 0, started = 0;
        if (ok && r.u64(n) && r.u64(started))
        {
            sum->count += n;
            sum->started = std::max(sum->started, started);
        }
    }, give);
}

void storage_backing::folder_named(const fs::share& s, std::string folder, std::function<void(int64_t)> cb)
{
    auto latest = std::make_shared<int64_t>(m_run.m_store.folder_named_ms(s.bucket, folder));
    if (m_run.m_store.shards() <= 1)
    {
        cb(*latest);
        return;
    }
    bytes::writer q;
    q.bytes(s.bucket);
    q.bytes(folder);
    m_run.node().fs_each("g" + q.take(), [latest](uint32_t, bool ok, std::string_view reply)
    {
        bytes::reader r(reply);
        uint64_t n = 0, started = 0, named = 0;
        if (ok && r.u64(n) && r.u64(started) && r.u64(named))
            *latest = std::max(*latest, static_cast<int64_t>(named));
    }, [latest, cb]() { cb(*latest); });
}

// A folder's modify time, and its change time where it keeps one, no earlier than the last name made, removed or
// replaced in it (xfstests generic/309: a file renamed over another in a folder; NFS's GETATTR as SMB's).
static void folder_times_past(fs::node& n, int64_t named_ms)
{
    if (named_ms <= n.mtime_ms)
        return;
    n.mtime_ms = named_ms;
    n.mtime_sub_ns = 0;
    if (n.times_set & fs::time_changed)
        n.changed_ft = std::max(n.changed_ft, static_cast<int64_t>(fs::filetime_of_ms(named_ms)));
}

void storage_backing::key_of_id(const fs::who& w, const fs::share& s, uint64_t fid, uint32_t gen,
                                std::function<void(fs::fs_err, std::string)> cb)
{
    (void)w;
    auto found = std::make_shared<std::string>(
        m_run.m_store.key_of_id(s.bucket, fid, gen != fs::any_generation ? &gen : nullptr));
    const auto give = [s, cb, found]()
    {
        if (found->empty() || !found->starts_with(s.prefix))
            cb(fs::fs_err::not_found, {});
        else
            cb(fs::fs_err::ok, *found);
    };
    if (!found->empty() || m_run.m_store.shards() <= 1)
    {
        give();
        return;
    }
    bytes::writer q;
    q.bytes(s.bucket);
    q.u64(fid);
    if (gen != fs::any_generation)
        q.u32(gen);
    m_run.node().fs_each("i" + q.take(), [found](uint32_t, bool ok, std::string_view reply)
    {
        if (ok && found->empty() && !reply.empty())
            *found = std::string(reply);
    }, give);
}

void storage_backing::resolve(const fs::who& w, const fs::share& s, std::string key,
                              std::function<void(std::string)> cb)
{
    if (s.case_sensitive)
    {
        cb(std::move(key));
        return;
    }
    const std::string folded = object_store::fold_key(key);
    // Of the keys that differ from `key` only in case, the first in order, inside the share: a share whose prefix is
    // another spelling of a folder does not reach past it.
    auto pick = [s, key, cb](std::vector<std::string> found)
    {
        std::sort(found.begin(), found.end());
        for (std::string& k : found)
            if (k != key && k.starts_with(s.prefix))
            {
                cb(std::move(k));
                return;
            }
        cb(key);
    };
    auto ask_shards = [this, s, folded, pick]()
    {
        auto all = std::make_shared<std::vector<std::string>>(m_run.m_store.folded_keys(s.bucket, folded));
        if (m_run.m_store.shards() <= 1)
        {
            pick(std::move(*all));
            return;
        }
        bytes::writer q;
        q.bytes(s.bucket);
        q.bytes(folded);
        m_run.node().fs_each("f" + q.take(), [all](uint32_t, bool ok, std::string_view reply)
        {
            bytes::reader r(reply);
            uint32_t n = 0;
            if (!ok || !r.u32(n))
                return;
            for (uint32_t i = 0; i < n && i < 64; ++i)
            {
                std::string k;
                if (!r.bytes(k, 4096))
                    return;
                all->push_back(std::move(k));
            }
        }, [all, pick]() { pick(std::move(*all)); });
    };
    // The folding itself first: a key written in lower case is no entry of any shard's map, being its own folding.
    if (folded == key)
    {
        ask_shards();
        return;
    }
    stat(w, s, folded, [folded, cb, ask_shards](fs::node n)
    {
        if (n.err == fs::fs_err::ok)
            cb(folded);
        else
            ask_shards();
    });
}

namespace
{

// A share's `hide_dot`: a name beginning with '.' is shown with FILE_ATTRIBUTE_HIDDEN.
void dot_hidden(const fs::share& s, std::string_view name, fs::node& n)
{
    if (!s.hide_dot)
        return;
    if (const size_t slash = name.rfind('/'); slash != std::string_view::npos)
        name.remove_prefix(slash + 1);
    if (name.size() > 1 && name.front() == '.')
    {
        n.has_attrs = true;
        n.attrs |= 0x2;
    }
}

}   // namespace

bool storage_backing::live_mtime(const fs::share& s, const std::string& key, int64_t& ft, uint8_t& sub)
{
    const auto live = m_run.live_staging(s.bucket, key);
    return live && !live->settled() && live->mtime_ft(ft, sub);
}

bool storage_backing::live_ctime(const fs::share& s, const std::string& key, int64_t& ft)
{
    const auto live = m_run.live_staging(s.bucket, key);
    return live && !live->settled() && live->ctime_ft(ft);
}

void storage_backing::stat(const fs::who& w_in, const fs::share& s_in, std::string key_in,
                           std::function<void(fs::node)> cb_in)
{
    if (!key_in.empty() && key_in.back() == '/')
        key_in.pop_back();
    // A name under a folder being renamed is found once the rename is over, where it is then; one asked while a
    // rename of it was told is asked again.
    if (m_run.after_tree_rename(s_in.bucket, key_in, false,
                                [this, w_in, s_in, key_in, cb_in]() { stat(w_in, s_in, key_in, cb_in); }))
        return;
    // What the steps below share, held once and not copied into each of their closures.
    struct stat_ctx
    {
        fs::who w;
        fs::share s;
        std::string key;
        std::function<void(fs::node)> cb;
        uint64_t since;
        std::weak_ptr<bool> alive;
    };
    const auto x = std::make_shared<const stat_ctx>(stat_ctx{w_in, s_in, std::move(key_in), std::move(cb_in),
                                                             m_run.m_tree_told_count, m_run.m_store.alive_token()});
    const fs::who& w = x->w;
    const fs::share& s = x->s;
    const std::string& key = x->key;
    const auto cb = [this, x](fs::node n)
    {
        if (!x->alive.expired() && *x->alive.lock() && m_run.tree_crossed(x->since, x->s.bucket, x->key, false))
        {
            stat(x->w, x->s, x->key, x->cb);
            return;
        }
        x->cb(std::move(n));
    };
    // A name the share's veto hides is not there.
    if (fs::vetoed(s, key))
    {
        cb(fs::node{});
        return;
    }
    // The share's root: no key, or its prefix without the slash.
    if (key.empty() || (s.prefix.size() == key.size() + 1 && s.prefix.back() == '/' && s.prefix.starts_with(key)))
    {
        fs::node n;
        n.err = fs::fs_err::ok;
        n.directory = true;
        // The share's root has no marker of its own: its bucket's making is its time, not 1970.
        n.mtime_ms = m_run.m_store.bucket_created_ms(s.bucket);
        folder_named(s, s.prefix, [n, cb](int64_t named) mutable
        {
            folder_times_past(n, named);
            cb(n);
        });
        return;
    }
    auto c = judge(w, s);
    m_run.m_store.stat_object(s.bucket, key, [this, c, x, cb](st r, const object_meta& m)
    {
        const fs::share& s = x->s;
        const std::string& key = x->key;
        if (r == st::ok && !is_delete_marker(m))
        {
            fs::node n = file_node(s.bucket, key, m);
            // Another open of the key on this shard writing it: its size and time are the file's until its commit,
            // as its bytes are to a read (read_into) -- close-to-open: a client sees another's writes once that one
            // closed, and on this server before. An open on another shard is asked for its writes by an open, not by
            // a stat.
            if (const auto live = m_run.live_staging(s.bucket, key);
                live && !live->settled() && !std::static_pointer_cast<storage_staging>(live)->overtaken_by(m))
            {
                n.size = live->size();
                // And its attributes, which a client set while it was open and its commit writes: a CREATE that comes
                // after the CLOSE and before the commit landed meets the file it closed (smbtorture smb2.dosmode).
                if (const decoded_header::fs_fields fs = std::static_pointer_cast<storage_staging>(live)->fs_now();
                    fs.has_attrs)
                {
                    n.has_attrs = true;
                    n.attrs = fs.attrs;
                }
                if (int64_t ns = 0; live->mtime_ns(ns))
                {
                    n.mtime_ms = ns / 1000000 - (ns % 1000000 < 0 ? 1 : 0);
                    n.mtime_sub_ns = static_cast<uint32_t>(ns - n.mtime_ms * 1000000);
                    // The change attribute's time: never older than the object's, a time set back included.
                    n.version_ms = std::max(n.version_ms, n.mtime_ms);
                }
                // A change of it that was no write (its allocation): the later of that and its modify time.
                if (int64_t ct = 0; live->ctime_ft(ct))
                {
                    n.changed_ft = std::max(ct, fs::filetime_of_ms_sub(n.mtime_ms, n.mtime_sub_ns));
                    n.times_set |= fs::time_changed;
                }
            }
            if (!m_run.app_allowed(c, "GET", s.bucket, key, {}, &m))
                n.err = fs::fs_err::access;
            dot_hidden(s, key, n);
            cb(n);
            return;
        }
        // A file a drive is writing with no object yet (show_open): this shard's, or any shard's by a listing of it.
        const auto uploaded = [this, c, x](const object_meta& u)
        {
            const fs::share& s = x->s;
            const std::string& key = x->key;
            fs::node n = file_node(s.bucket, key, u);
            if (!m_run.app_allowed(c, "GET", s.bucket, key, {}, &u))
                n.err = fs::fs_err::access;
            dot_hidden(s, key, n);
            return n;
        };
        if (const object_meta* u = m_run.m_store.find_upload(s.bucket, key))
        {
            cb(uploaded(*u));
            return;
        }
        // A folder is its marker or anything under it.
        if (!m_run.app_lists(c, s.bucket, key + "/", true))
        {
            cb(fs::node{});
            return;
        }
        const auto as_folder = [this, x, cb]()
        {
            const fs::share& s = x->s;
            const std::string& key = x->key;
            list_query q;
            q.prefix   = key + "/";
            q.max_keys = 1;
            q.with_uploads = true;
            m_run.m_node.list(s.bucket, q, [this, x, cb](st r2, list_page p)
            {
                const fs::share& s = x->s;
                const std::string& key = x->key;
                fs::node n;
                if (r2 == st::ok && (!p.objects.empty() || !p.prefixes.empty()))
                {
                    dot_hidden(s, key, n);
                    n.err = fs::fs_err::ok;
                    n.directory = true;
                    n.file_id = id_of(s.bucket, key + "/");
                    // The marker's time as every protocol shows a file's (x-amz-meta-mtime, which the sweep writes the
                    // moment of its names' last change into), and its change time.
                    if (!p.objects.empty() && p.objects.front().key == key + "/")
                    {
                        const fs::node m = file_node(s.bucket, key + "/", p.objects.front().meta);
                        n.mtime_ms = m.mtime_ms;
                        n.mtime_sub_ns = m.mtime_sub_ns;
                        n.changed_ft = m.changed_ft;
                        n.times_set |= m.times_set & fs::time_changed;
                    }
                    else
                        n.mtime_ms = m_run.m_store.bucket_created_ms(s.bucket);
                    folder_named(s, key + "/", [n, cb](int64_t named) mutable
                    {
                        folder_times_past(n, named);
                        cb(n);
                    });
                    return;
                }
                cb(n);
            });
        };
        if (m_run.m_store.shards() <= 1)
        {
            as_folder();
            return;
        }
        list_query q;
        q.prefix       = key;
        q.max_keys     = 1;
        q.with_uploads = true;
        m_run.m_node.list(s.bucket, q, [uploaded, x, cb, as_folder](st r2, list_page p)
        {
            if (r2 == st::ok && !p.objects.empty() && p.objects.front().key == x->key)
                cb(uploaded(p.objects.front().meta));
            else
                as_folder();
        });
    });
}

void storage_backing::list(const fs::who& w, const fs::share& s, std::string folder, std::string cursor, size_t max,
                           std::function<void(fs::fs_err, std::vector<fs::entry>, std::string)> cb)
{
    // A folder being renamed, or the one it is in, is listed once the rename is over: each name once, never half of
    // the old folder and half of the new.
    if (m_run.after_tree_rename(s.bucket, folder, true, [this, w, s, folder, cursor, max, cb]()
                                { list(w, s, folder, cursor, max, cb); }))
        return;
    cb = [this, w, s, folder, cursor, max, since = m_run.m_tree_told_count,
          alive = std::weak_ptr<bool>(m_run.m_store.alive_token()), cb = std::move(cb)](fs::fs_err e,
                                                                                       std::vector<fs::entry> v,
                                                                                       std::string next)
    {
        if (!alive.expired() && *alive.lock() && m_run.tree_crossed(since, s.bucket, folder, true))
        {
            list(w, s, folder, cursor, max, cb);
            return;
        }
        cb(e, std::move(v), std::move(next));
    };
    auto c = judge(w, s);
    if (!m_run.app_lists(c, s.bucket, folder, true))
    {
        cb(fs::fs_err::access, {}, {});
        return;
    }
    list_query q;
    q.prefix    = folder;
    q.delimiter = "/";
    q.max_keys  = max;
    // The files the drives are writing with no object yet are in a folder too (show_open).
    q.with_uploads = true;
    if (!cursor.empty())
    {
        q.resume_at  = cursor;
        q.has_resume = true;
    }
    m_run.m_node.list(s.bucket, q, [this, s, folder, cb](st r, list_page p)
    {
        if (r != st::ok)
        {
            cb(err_of(r), {}, {});
            return;
        }
        // Files and folders in one order, as the store lists their keys.
        std::vector<fs::entry> out;
        out.reserve(p.objects.size() + p.prefixes.size());
        size_t i = 0, j = 0;
        while (i < p.objects.size() || j < p.prefixes.size())
        {
            const bool file = j == p.prefixes.size() || (i < p.objects.size() && p.objects[i].key < p.prefixes[j]);
            fs::entry e;
            if (file)
            {
                const list_entry& o = p.objects[i++];
                if (o.key == folder)
                    continue;
                e.name = o.key.substr(folder.size());
                e.n = file_node(s.bucket, o.key, o.meta);
            }
            else
            {
                const std::string& sub = p.prefixes[j++];
                e.name = sub.substr(folder.size(), sub.size() - folder.size() - 1);
                e.n.err = fs::fs_err::ok;
                e.n.directory = true;
                e.n.file_id = id_of(s.bucket, sub);
            }
            // What the share's veto hides is left out, and a dot name shown hidden with hide_dot.
            if (fs::vetoed(s, folder + e.name))
                continue;
            dot_hidden(s, e.name, e.n);
            out.push_back(std::move(e));
        }
        std::string next = p.truncated ? p.resume_at : std::string{};
        // A folder of the listing is a prefix and has no time; its marker's is it, else the bucket's making, as
        // stat() gives -- a client shows 1970 for a folder of none (SMB QUERY_DIRECTORY, NFS READDIR, SFTP).
        std::vector<size_t> folders;
        for (size_t k = 0; k < out.size(); ++k)
            if (out[k].n.directory)
                folders.push_back(k);
        if (folders.empty())
        {
            cb(fs::fs_err::ok, std::move(out), std::move(next));
            return;
        }
        struct pending
        {
            std::vector<fs::entry> out;
            std::string next;
            size_t left{0};
            std::function<void(fs::fs_err, std::vector<fs::entry>, std::string)> cb;
        };
        auto pd = std::make_shared<pending>();
        pd->out = std::move(out);
        pd->next = std::move(next);
        pd->left = folders.size();
        pd->cb = cb;
        const int64_t made = m_run.m_store.bucket_created_ms(s.bucket);
        for (const size_t k : folders)
        {
            pd->out[k].n.mtime_ms = made;
            m_run.m_store.stat_object(s.bucket, folder + pd->out[k].name + "/", [pd, k](st r2, const object_meta& m)
            {
                if (r2 == st::ok && !is_delete_marker(m) && m.mtime_ms)
                    pd->out[k].n.mtime_ms = m.mtime_ms;
                if (--pd->left == 0)
                    pd->cb(fs::fs_err::ok, std::move(pd->out), std::move(pd->next));
            });
        }
    });
}

bool storage_backing::names_until_flush() const
{
    return m_run.m_owner.get_fsync().empty() && m_run.m_store.syncfs_covers();
}

bool storage_backing::closes_share_syncs() const
{
    // --fsync interval or never syncs no commit, and a close waits for none; where one syncfs covers nothing (FUSE),
    // each close syncs its own file.
    return !m_run.m_io.relaxed() && m_run.m_store.syncfs_covers();
}

void storage_backing::sync_names(std::function<void(fs::fs_err)> cb)
{
    m_run.m_store.sync_names([cb = std::move(cb)](st r) { cb(r == st::ok ? fs::fs_err::ok : fs::fs_err::io); });
}

uint64_t storage_backing::max_file_bytes() const
{
    return m_run.m_store.options().max_object_bytes;
}

uint64_t storage_backing::watch(const fs::who& w, const fs::share& s, std::string folder, bool tree,
                                std::function<void(const fs::key_change&)> sink, std::function<void()> ready)
{
    // A folder is watched by whoever may list it.
    if (!m_run.app_lists(judge(w, s), s.bucket, folder, true))
        return 0;
    return m_run.watch(s.bucket, std::move(folder), tree, std::move(sink), std::move(ready));
}

void storage_backing::unwatch(uint64_t id)
{
    m_run.unwatch(id);
}

void storage_backing::read(const fs::who& w, const fs::share& s, std::string key, uint64_t off, uint32_t len,
                           std::function<void(fs::fs_err, std::string)> cb)
{
    auto buf = std::make_shared<std::string>();
    socketley::string_room(*buf, len);
    read_into(w, s, std::move(key), off, len, buf->data(), [buf, cb = std::move(cb)](fs::fs_err e, uint32_t got)
    {
        buf->resize(e == fs::fs_err::ok ? got : 0);
        cb(e, std::move(*buf));
    });
}

void storage_run::read_object_bytes(int fd, uint64_t data_off, const object_meta& m, uint64_t off, uint32_t len,
                                    char* dst, std::function<void(fs::fs_err, uint32_t)> cb)
{
    // Bytes stored sealed, packed or in a tier are decoded from a descriptor of their own, which the decoder closes.
    if (is_encrypted(m) || is_compressed(m) || is_tiered(m))
    {
        const int own = is_tiered(m) ? -1 : ::fcntl(fd, F_DUPFD_CLOEXEC, 0);
        if (!is_tiered(m) && own < 0)
        {
            cb(fs::fs_err::io, 0);
            return;
        }
        storage_staging::read_decoded(*this, own, data_off, m, off, len, dst, std::move(cb));
        return;
    }
    if (off >= m.size)
    {
        cb(fs::fs_err::ok, 0);
        return;
    }
    const uint32_t n = static_cast<uint32_t>(std::min<uint64_t>(len, m.size - off));
    if (!m_io.pread(fd, dst, n, data_off + off, [cb](int64_t r)
        {
            cb(r < 0 ? fs::fs_err::io : fs::fs_err::ok, r < 0 ? 0 : static_cast<uint32_t>(r));
        }))
        cb(fs::fs_err::io, 0);
}

void storage_backing::read_into(const fs::who& w, const fs::share& s, std::string key, uint64_t off, uint32_t len,
                                char* dst, std::function<void(fs::fs_err, uint32_t)> cb)
{
    read_into_as(judge(w, s), s, std::move(key), off, len, dst, std::move(cb));
}

void storage_backing::read_into_as(std::shared_ptr<conn> c, const fs::share& s, std::string key, uint64_t off,
                                   uint32_t len, char* dst, std::function<void(fs::fs_err, uint32_t)> cb)
{
    m_run.m_store.open_object(s.bucket, key, 0, [this, c, s, key, off, len, dst, cb](open_result o)
    {
        const auto done = [this, &o, &cb](fs::fs_err e)
        {
            if (o.fd >= 0)
                m_run.m_loop.close_fd(o.fd);
            cb(e, 0);
        };
        if (o.status != st::ok)
        {
            done(err_of(o.status));
            return;
        }
        if (!m_run.app_allowed(c, "GET", s.bucket, key, {}, &o.meta))
        {
            done(fs::fs_err::access);
            return;
        }
        if (!storage_run::av_admits(*c) && !storage_run::av_found(o.meta).empty())
        {
            done(fs::fs_err::virus);
            return;
        }
        // Another open of the key on this shard writing it: its bytes are the file's until its commit, as its size is
        // to a stat -- a read of the object alone gave an NFS client the old bytes at the new length.
        if (const auto live = std::static_pointer_cast<storage_staging>(m_run.live_staging(s.bucket, key));
            live && !live->settled())
        {
            if (o.fd >= 0)
                m_run.m_loop.close_fd(o.fd);
            live->read_into(off, len, dst, cb);
            return;
        }
        // Bytes stored sealed, packed or in a tier: their plaintext, as S3 and WebDAV give it.
        if (is_encrypted(o.meta) || is_compressed(o.meta) || is_tiered(o.meta))
        {
            const int fd = o.fd;
            o.fd = -1;
            storage_staging::read_decoded(m_run, is_tiered(o.meta) ? -1 : fd, o.data_off, o.meta, off, len, dst, cb);
            if (is_tiered(o.meta) && fd >= 0)
                m_run.m_loop.close_fd(fd);
            return;
        }
        if (off >= o.meta.size)
        {
            done(fs::fs_err::ok);
            return;
        }
        const uint32_t n = static_cast<uint32_t>(std::min<uint64_t>(len, o.meta.size - off));
        const int fd = o.fd;
        o.fd = -1;
        if (!m_run.m_io.pread(fd, dst, n, o.data_off + off, [this, fd, cb](int64_t r)
            {
                m_run.m_loop.close_fd(fd);
                if (r < 0)
                    cb(fs::fs_err::io, 0);
                else
                    cb(fs::fs_err::ok, static_cast<uint32_t>(r));
            }))
        {
            m_run.m_loop.close_fd(fd);
            cb(fs::fs_err::io, 0);
        }
    });
}

void storage_backing::open(const fs::who& w, const fs::share& s, std::string key, fs::open_ask ask,
                           std::function<void(fs::fs_err, std::shared_ptr<fs::handle>, fs::open_got)> cb)
{
    // A name the share's veto hides is not there, and a file with an ending it denies is not written.
    if (fs::vetoed(s, key))
    {
        cb(fs::fs_err::not_found, nullptr, {});
        return;
    }
    if (((ask.uses & fs::use_write) || ask.overwrite) && fs::ext_denied(s, key))
    {
        cb(fs::fs_err::access, nullptr, {});
        return;
    }
    auto c = judge(w, s);
    // A WebDAV client's lock is a share mode to every other protocol: an open that would write or remove what it
    // covers is refused, a lock's token being nothing a drive's client can give (the table is the same on every shard).
    if ((ask.uses & (fs::use_write | fs::use_delete)) && w.protocol != "webdav" && m_run.m_locks.size() &&
        m_run.m_locks.may_change(s.bucket, key, ask.directory, (ask.uses & fs::use_delete) != 0, {},
                                 m_run.lock_principal(*c), static_cast<int64_t>(m_run.m_store.now_ms())) != fs::fs_err::ok)
    {
        cb(fs::fs_err::lock_conflict, nullptr, {});
        return;
    }
    // A bucket another node keeps the locks of: no lease here, whose breaks that node could not send, and an open for
    // writing asked of that node first.
    if (const replication_target* home = m_run.lock_home_elsewhere(s.bucket))
    {
        ask.lease.want = 0;
        if (ask.uses & (fs::use_write | fs::use_delete))
        {
            std::weak_ptr<bool> alive = m_run.m_store.alive_token();
            const std::string name = home->name;
            m_run.lock_home_open(*home, s.bucket, key, ask, m_run.lock_principal(*c), w.protocol != "webdav",
                                 [this, alive, w, c, s, key, ask, cb, name](fs::fs_err e, uint64_t token)
            {
                if (alive.expired() || !*alive.lock())
                    return;
                if (e != fs::fs_err::ok)
                {
                    cb(e, nullptr, {});
                    return;
                }
                enter_open(w, c, s, key, ask, name, token, cb);
            });
            return;
        }
    }
    enter_open(w, c, s, std::move(key), std::move(ask), {}, 0, std::move(cb));
}

void storage_backing::enter_open(const fs::who& w_in, const std::shared_ptr<conn>& c_in, const fs::share& s_in,
                                 std::string key_in, fs::open_ask ask_in, std::string home_in, uint64_t token_in,
                                 std::function<void(fs::fs_err, std::shared_ptr<fs::handle>, fs::open_got)> cb_in)
{
    const uint64_t id = static_cast<uint64_t>(m_run.m_store.shard()) << 48 |
                        static_cast<uint64_t>(m_run.m_handle_epoch & 0xFFFF) << 32 | (m_run.m_next_handle++ & 0xFFFFFFFF);
    ask_in.proto = fs::break_proto_of(w_in.protocol);
    // What the open's steps read, held once: each callback carries it, not copies of the share, the who and the key.
    struct open_ctx
    {
        std::weak_ptr<bool> alive;
        fs::who w;
        std::shared_ptr<conn> c;
        fs::share s;
        std::string key;
        fs::open_ask ask;
        std::string home;
        uint64_t token;
        std::function<void(fs::fs_err, std::shared_ptr<fs::handle>, fs::open_got)> cb;
    };
    auto x = std::make_shared<const open_ctx>(open_ctx{m_run.m_store.alive_token(), w_in, c_in, s_in, std::move(key_in),
                                                       std::move(ask_in), std::move(home_in), token_in, std::move(cb_in)});
    auto entered = [this, x, id](fs::fs_err e, fs::open_got got)
    {
        if (x->alive.expired() || !*x->alive.lock())
            return;
        const auto& c = x->c;
        const auto& s = x->s;
        const auto& key = x->key;
        const auto& ask = x->ask;
        const auto& home = x->home;
        const uint64_t token = x->token;
        const auto& cb = x->cb;
        if (e != fs::fs_err::ok)
        {
            if (token)
                m_run.lock_home_release(home, token);
            cb(e, nullptr, {});
            return;
        }
        // A named stream's handle is its entry of the table alone: its key is the stream's there, and it reads nothing.
        auto h = std::make_shared<storage_handle>(m_run, c, s.bucket, ask.stream.empty() ? key : fs::table_key(key, ask), id,
                                                  got.lease_state || got.breaking ? ask.lease.key : std::string{});
        h->spoken(ask.proto);
        if (token)
            h->held_at(home, token);
        // The file as it is now, after what other shards' opens wrote was committed for this one.
        const auto found = [](fs::open_got& g, const object_meta& m)
        {
            g.sized = true;
            g.size = m.size;
            // The time every protocol shows (a client's, x-amz-meta-mtime), not the object's own: smbtorture's reopen to
            // write read "now" for a time it had set.
            uint8_t sub = 0;
            g.mtime_ms = fs::ms_of_filetime_floor(shown_mtime_ft(m, &sub), &g.mtime_sub_ns);
            g.mtime_sub_ns += sub;
        };
        if (key.empty() || key.back() == '/' || !ask.stream.empty())
        {
            cb(fs::fs_err::ok, h, got);
            return;
        }
        // An open that would change a file a share's `worm` holds is refused, and audited.
        const bool changes = (ask.uses & (fs::use_write | fs::use_delete)) || ask.overwrite;
        const bool worm = changes && s.worm_ms > 0;
        if (!(ask.uses & fs::use_read))
        {
            if (!got.flushed && !worm)
            {
                cb(fs::fs_err::ok, h, got);
                return;
            }
            m_run.m_store.stat_object(s.bucket, key, [this, x, h, got, found](st r, const object_meta& m) mutable
            {
                const auto& w = x->w;
                const auto& s = x->s;
                const auto& key = x->key;
                const auto& cb = x->cb;
                if (r == st::ok && !is_delete_marker(m))
                {
                    if (m_run.worm_refuses(w, s, key, m, "open"))
                    {
                        cb(fs::fs_err::access, nullptr, {});
                        return;
                    }
                    found(got, m);
                }
                cb(fs::fs_err::ok, h, got);
            });
            return;
        }
        m_run.m_store.open_object(s.bucket, key, 0, [this, x, h, got, found, changes](open_result o) mutable
        {
            const auto& w = x->w;
            const auto& c = x->c;
            const auto& s = x->s;
            const auto& key = x->key;
            const auto& cb = x->cb;
            if (o.status == st::ok && !is_delete_marker(o.meta))
            {
                // What clamd found something in is read by an admin alone (share_P76 6.9).
                const std::string virus = storage_run::av_found(o.meta);
                if ((!virus.empty() && !storage_run::av_admits(*c)) ||
                    (changes && m_run.worm_refuses(w, s, key, o.meta, "open")))
                {
                    if (!virus.empty() && s.audit)
                    {
                        fs::audit_record ar;
                        ar.action = "refused";
                        ar.share = s.name;
                        ar.bucket = s.bucket;
                        ar.key = key;
                        ar.result = "virus";
                        ar.detail = virus;
                        m_run.audit(w, std::move(ar));
                    }
                    if (o.fd >= 0)
                        m_run.m_loop.close_fd(o.fd);
                    cb(virus.empty() ? fs::fs_err::access : fs::fs_err::virus, nullptr, {});
                    return;
                }
                found(got, o.meta);
                if (s.audit == share_audit_all)
                {
                    fs::audit_record ar;
                    ar.action = "read";
                    ar.share = s.name;
                    ar.bucket = s.bucket;
                    ar.key = key;
                    m_run.audit(w, std::move(ar));
                }
            }
            h->pin(std::move(o));
            cb(fs::fs_err::ok, h, got);
        });
    };
    // Shard 0 keeps the table: the open is entered there as it is, not written to a call and read back.
    if (m_run.m_store.shard() == 0)
    {
        m_run.open_decide(fs::table_key(x->s.bucket + '\0' + x->key, x->ask), id, x->ask, std::move(entered));
        return;
    }
    m_run.handle_call(storage_run::open_call(x->s.bucket + '\0' + x->key, id, x->ask),
                      [entered = std::move(entered)](fs::fs_err e, std::string_view more)
    {
        fs::open_got got;
        if (e == fs::fs_err::ok && !storage_run::open_answer_read(more, got))
            e = fs::fs_err::io;
        entered(e, std::move(got));
    });
}

std::shared_ptr<fs::staging> storage_run::live_staging(const std::string& bucket, const std::string& key) const
{
    if (m_live_stagings.empty())
        return nullptr;
    m_live_probe.assign(bucket);
    m_live_probe.push_back('\0');
    m_live_probe.append(key);
    const auto it = m_live_stagings.find(m_live_probe);
    return it == m_live_stagings.end() ? nullptr : it->second.lock();
}

void storage_backing::watch_locks(std::weak_ptr<std::function<void()>> fn)
{
    m_run.m_state_watchers.push_back(std::move(fn));
}

uint64_t storage_backing::new_file_id(const fs::share& s, const std::string& key, int64_t created_ft)
{
    // Kept for its staging, which may come as late as the open's close; a CREATE that never writes leaves its entry,
    // so the table is emptied when it grows past what opens at once make.
    if (m_run.m_new_ids.size() >= 65536)
        m_run.m_new_ids.clear();
    uint64_t id = random_u64();
    m_run.m_new_ids[s.bucket + '\0' + key] = {id, created_ft};
    return id;
}

void storage_backing::stage(const fs::who& w, const fs::share& s, std::string key, bool keep,
                            std::function<void(fs::fs_err, std::shared_ptr<fs::staging>)> cb)
{
    stage_as(judge(w, s), s, w, std::move(key), keep, std::move(cb));
}

void storage_backing::stage_as(std::shared_ptr<conn> c, const fs::share& s, const fs::who& w, std::string key, bool keep,
                               std::function<void(fs::fs_err, std::shared_ptr<fs::staging>)> cb)
{
    if (fs::vetoed(s, key) || fs::ext_denied(s, key) || !m_run.app_allowed(c, "PUT", s.bucket, key))
    {
        cb(fs::fs_err::access, nullptr);
        return;
    }
    // What the steps below share, kept once and not copied into each of their closures.
    struct ctx
    {
        std::shared_ptr<conn> c;
        fs::share s;
        fs::who w;
        std::string key;
        bool keep;
        std::function<void(fs::fs_err, std::shared_ptr<fs::staging>)> cb;
    };
    const auto x = std::make_shared<const ctx>(ctx{std::move(c), s, w, std::move(key), keep, std::move(cb)});
    // Every open of a key on this shard writes one staging, so each reads what the others wrote before it is
    // committed, as opens of one file on a disk do; one that empties the file empties it for all of them.
    const auto shared = [x](const std::shared_ptr<fs::staging>& live)
    {
        static_cast<storage_staging&>(*live).opened_by(x->w.parent_lease, false);
        if (x->keep)
        {
            x->cb(fs::fs_err::ok, live);
            return;
        }
        live->truncate(0, [live, x](fs::fs_err e) { x->cb(e, e == fs::fs_err::ok ? live : nullptr); });
    };
    if (const auto live = m_run.live_staging(x->s.bucket, x->key))
    {
        shared(live);
        return;
    }
    std::weak_ptr<bool> alive = m_run.m_store.alive_token();
    m_run.m_store.open_tmp(x->s.bucket, [this, alive, x, shared](int fd, std::string name)
    {
        const fs::share& s = x->s;
        const std::string& key = x->key;
        const auto& cb = x->cb;
        if (fd < 0)
        {
            cb(fs::fs_err::io, nullptr);
            return;
        }
        // The bytes go behind room for the object's header, so the commit makes this file the object; a bucket that
        // encrypts or keeps versions writes its object anew from them instead.
        object_meta base;
        m_run.replication_mark(s.bucket, key, base, false, false);
        reserve_checksum(base, default_checksum_algo);
        // The file layer changes the object: its id and generation are written down now (8.2.1), the object's below
        // it or a new file's (take_identity), at one width so the header's room does not depend on which.
        set_file_id(base, default_file_id(s.bucket, key), 1);
        const bool in_place = !m_run.m_store.bucket_encrypts(s.bucket);
        const bool versioned = m_run.m_store.bucket_versioning(s.bucket) != versioning::off;
        // Room for what the commit adds: the parts' size and, in a versioned bucket, the version it is given.
        object_meta sized = base;
        sized.parts = drive_max_parts;
        sized.extra.emplace_back(std::string(part_sizes_extra), std::string(20, '9'));
        if (versioned)
            set_version_extra(sized, version_tag{0, std::string(32, '0'), false});
        // Room for wide slots (object_format.h) whatever the file comes to, its size unknown until its commit: the commit
        // writes the header's own fields and leaves the rest the hole it is, so a small file's object takes no block
        // more, and a large one's has them without its bytes ever moved.
        const uint64_t hdr =
            in_place ? std::max<uint64_t>(object_header_len(key, sized), wide_header_len(key, sized)) : 0;
        auto stg = std::make_shared<storage_staging>(m_run, s.bucket, key, fd, std::move(name), hdr, std::move(base),
                                                     versioned);
        stg->set_writer(x->w.user);
        stg->set_share(x->w, s);
        stg->set_versions(s.versions_ms);
        stg->opened_by(x->w.parent_lease, true);
        // One made meanwhile by another open is the one, and this one goes unused.
        const auto made = [this, x, stg, shared]()
        {
            if (const auto live = m_run.live_staging(x->s.bucket, x->key))
            {
                shared(live);
                return;
            }
            m_run.m_live_stagings[x->s.bucket + '\0' + x->key] = stg;
            x->cb(fs::fs_err::ok, stg);
        };
        const auto go = [this, alive, x, stg, made]()
        {
            if (!x->keep)
            {
                made();
                return;
            }
            const auto may_read = [this, x](const object_meta& m)
            {
                return m_run.app_allowed(x->c, "GET", x->s.bucket, x->key, {}, &m);
            };
            stg->fill(may_read, [alive, stg, x, made](fs::fs_err e)
            {
                if (alive.expired() || !*alive.lock())
                    return;
                if (e != fs::fs_err::ok)
                    x->cb(e, nullptr);
                else
                    made();
            });
        };
        // Whether the key had a file: the file this one is (its id and generation; a staging that keeps the bytes takes
        // them as it reads them), which the audit tells a create from a write by, and, for a share's quota, how large the
        // one an overwrite replaces is.
        const bool keep = x->keep;
        const bool replaces = s.quota_bytes && !keep;
        if (keep && !s.audit)
        {
            go();
            return;
        }
        m_run.m_store.stat_object(s.bucket, key, [alive, stg, go, keep, audit = s.audit, replaces](st r,
                                                                                                 const object_meta& m)
        {
            if (alive.expired() || !*alive.lock())
                return;
            const bool there = r == st::ok && !is_delete_marker(m);
            if (audit)
                stg->set_existed(there);
            if (replaces && there)
                stg->set_replaced(m.size);
            if (!keep)
                stg->take_identity(there ? &m : nullptr);
            go();
        });
    });
}

void storage_backing::make_folder(const fs::who& w, const fs::share& s, std::string key, std::function<void(fs::fs_err)> cb)
{
    auto c = judge(w, s);
    if (fs::vetoed(s, key) || !m_run.app_allowed(c, "PUT", s.bucket, key))
    {
        cb(fs::fs_err::access);
        return;
    }
    // A folder that is there -- its marker, or anything under it -- is answered `exists` (POSIX's EEXIST; SFTP's
    // failure, NFS4ERR_EXIST, FTP's 550), not made again: its marker put over itself cost a commit and its syncs for
    // every folder of an rsync -a that changed nothing, and moved the folder's time to now.
    stat(w, s, key, [this, s, key, cb](fs::node n)
    {
        if (n.err == fs::fs_err::ok && n.directory)
        {
            cb(fs::fs_err::exists);
            return;
        }
        object_meta meta;
        meta.content_type = "application/x-directory";
        s3_error err;
        auto put = m_run.put_whole(s.bucket, key, std::move(meta), std::string{}, [cb](st r, const put_result*)
        {
            cb(err_of(r));
        }, err);
        if (!put)
            cb(fs::fs_err::io);
    });
}

void storage_backing::remove(const fs::who& w, const fs::share& s, std::string key, bool tree,
                             std::function<void(fs::fs_err)> cb)
{
    auto c = judge(w, s);
    if (!m_run.app_allowed(c, "DELETE", s.bucket, key))
    {
        cb(fs::fs_err::access);
        return;
    }
    const auto drop = [this, w, s, key, cb](uint64_t size)
    {
        // An SMB client's delete-on-close: durable at its FLUSH, answered before (names_until_flush).
        change_origin who;
        who.until_flush = w.protocol == "smb" && names_until_flush();
        m_run.m_store.remove_version(s.bucket, key, {}, [this, w, s, key, cb, size](remove_result rr)
        {
            if (rr.status == st::ok && rr.existed)
                m_run.notify_delete(s.bucket, key);
            // A share's quota has the room back at once, not when its folder is next counted.
            if (rr.status == st::ok && rr.existed && size)
                m_run.share_used_add(s, -static_cast<int64_t>(size));
            const fs::fs_err e = rr.status == st::ok ? fs::fs_err::ok : err_of(rr.status);
            if (s.audit)
            {
                fs::audit_record ar;
                ar.action = "remove";
                ar.share = s.name;
                ar.bucket = s.bucket;
                ar.key = key;
                ar.result = fs::name_of(e);
                m_run.audit(w, std::move(ar));
            }
            cb(e);
        }, false, std::move(who));
    };
    const auto gone = [this, s, key, drop]()
    {
        if (!s.quota_bytes)
        {
            drop(0);
            return;
        }
        m_run.m_store.stat_object(s.bucket, key, [drop](st r, const object_meta& m) { drop(r == st::ok ? m.size : 0); });
    };
    if (key.empty() || key.back() != '/')
    {
        // A file a share's `worm` holds stays, its removal refused and audited.
        if (s.worm_ms > 0)
        {
            m_run.m_store.stat_object(s.bucket, key, [this, w, s, key, cb, gone](st r, const object_meta& m)
            {
                if (r == st::ok && m_run.worm_refuses(w, s, key, m, "remove"))
                    cb(fs::fs_err::access);
                else
                    gone();
            });
            return;
        }
        gone();
        return;
    }
    // A folder with `tree`: what lies under it removed first, each as its own removal is judged (a file in use or
    // a share's worm keeps it, and the folder then stays, not_empty), then the folder as a folder alone.
    if (tree)
    {
        struct pass
        {
            std::vector<std::pair<std::string, bool>> items;
            std::string cursor;
            bool kept{false};
        };
        auto p = std::make_shared<pass>();
        std::weak_ptr<bool> alive = m_run.m_store.alive_token();
        auto each = std::make_shared<std::function<void(size_t)>>();
        std::weak_ptr<std::function<void(size_t)>> w_each = each;
        auto page = std::make_shared<std::function<void()>>();
        std::weak_ptr<std::function<void()>> w_page = page;
        *each = [this, alive, w, s, key, p, w_each, cb](size_t k)
        {
            auto each = w_each.lock();
            if (!each || alive.expired() || !*alive.lock())
                return;
            if (k == p->items.size())
            {
                if (p->kept)
                {
                    cb(fs::fs_err::not_empty);
                    return;
                }
                remove(w, s, key, false, cb);
                return;
            }
            const auto& [name, folder] = p->items[k];
            remove(w, s, key + name + (folder ? "/" : ""), folder, [p, each, k](fs::fs_err e)
            {
                if (e != fs::fs_err::ok && e != fs::fs_err::not_found)
                    p->kept = true;
                (*each)(k + 1);
            });
        };
        *page = [this, alive, w, s, key, p, w_page, each]()
        {
            auto page = w_page.lock();
            if (!page || alive.expired() || !*alive.lock())
                return;
            list(w, s, key, p->cursor, 1000, [p, page, each](fs::fs_err e, std::vector<fs::entry> got, std::string nx)
            {
                if (e == fs::fs_err::ok)
                    for (fs::entry& x : got)
                        p->items.emplace_back(std::move(x.name), x.n.directory);
                if (e == fs::fs_err::ok && !nx.empty())
                {
                    p->cursor = std::move(nx);
                    (*page)();
                    return;
                }
                (*each)(0);
            });
        };
        (*page)();
        return;
    }
    // A folder goes empty and alone: its marker, once nothing lies under it.
    list_query q;
    q.prefix   = key;
    q.max_keys = 2;
    m_run.m_node.list(s.bucket, q, [key, cb, gone](st r, list_page p)
    {
        if (r != st::ok)
        {
            cb(err_of(r));
            return;
        }
        for (const list_entry& e : p.objects)
            if (e.key != key)
            {
                cb(fs::fs_err::not_empty);
                return;
            }
        if (!p.prefixes.empty())
        {
            cb(fs::fs_err::not_empty);
            return;
        }
        gone();
    });
}

// ─── Folders being renamed ──────────────────────────────────────────────────

namespace
{
// The folder `f` (ending in '/') lies in: "" for one at the bucket's root.
std::string folder_above(const std::string& f)
{
    if (f.size() < 2)
        return {};
    const size_t at = f.rfind('/', f.size() - 2);
    return at == std::string::npos ? std::string() : f.substr(0, at + 1);
}
// How long a rename's word keeps listings waiting, counted from the last word of it: past it a listing goes on (a
// shard that died mid-rename) and may see both halves, as S3 does. A rename under way says so again this often, so
// one of a million files is waited for as one of ten is. And how many renames told are kept to judge a listing that
// ran across one by.
constexpr int64_t tree_rename_hold_ms = 120000;
constexpr int64_t tree_rename_again_ms = 30000;
constexpr size_t  tree_told_kept      = 64;
}   // namespace

bool storage_run::tree_covers(const tree_rename& t, const std::string& bucket, const std::string& path, bool listing)
{
    if (t.bucket != bucket)
        return false;
    for (const std::string* f : {&t.from, &t.to})
        if (path.starts_with(*f) || (listing ? path == folder_above(*f) : path + '/' == *f))
            return true;
    return false;
}

bool storage_run::after_tree_rename(const std::string& bucket, const std::string& path, bool listing,
                                    std::function<void()> again)
{
    for (const tree_rename& t : m_tree_renames)
        if (tree_covers(t, bucket, path, listing))
        {
            m_tree_waiters.push_back(std::move(again));
            return true;
        }
    return false;
}

bool storage_run::tree_crossed(uint64_t since, const std::string& bucket, const std::string& path, bool listing) const
{
    if (since == m_tree_told_count)
        return false;
    for (const tree_rename& t : m_tree_told)
        if (t.told > since && tree_covers(t, bucket, path, listing))
            return true;
    // Told longer ago than the renames kept: made again to be sure.
    return m_tree_told.empty() || m_tree_told.front().told > since + 1;
}

void storage_run::tree_rename_told(std::string bucket, std::string from, std::string to)
{
    const int64_t now = static_cast<int64_t>(m_store.now_ms());
    // Told again while it runs: it is still under way, and has its time again.
    for (tree_rename& r : m_tree_renames)
        if (r.bucket == bucket && r.from == from && r.to == to)
        {
            r.until_ms = now + tree_rename_hold_ms;
            return;
        }
    tree_rename t{std::move(bucket), std::move(from), std::move(to), ++m_tree_told_count, now + tree_rename_hold_ms};
    m_tree_told.push_back(t);
    while (m_tree_told.size() > tree_told_kept)
        m_tree_told.pop_front();
    m_tree_renames.push_back(t);
    tree_rename_watch(t.told, tree_rename_hold_ms);
}

void storage_run::tree_rename_watch(uint64_t told, int64_t wait_ms)
{
    // A rename that neither says it is over nor that it still runs (its shard gone) holds its folders' listings no
    // longer than its time; counted and logged, as a listing may then show part of both folders.
    std::weak_ptr<bool> alive = m_store.alive_token();
    if (!m_io.after(std::chrono::milliseconds(wait_ms), [this, alive, told](int64_t)
        {
            if (alive.expired() || !*alive.lock())
                return;
            const auto it = std::find_if(m_tree_renames.begin(), m_tree_renames.end(),
                                         [told](const tree_rename& r) { return r.told == told; });
            if (it == m_tree_renames.end())
                return;
            const int64_t now = static_cast<int64_t>(m_store.now_ms());
            if (it->until_ms > now)
            {
                tree_rename_watch(told, it->until_ms - now);
                return;
            }
            ++m_c.drive_moves_dir_unheld;
            LOG_WARN(("storage: the rename of the folder \"" + it->from + "\" in bucket " + it->bucket +
                      " gave no sign for two minutes; its listings go on, and may show part of both folders").c_str());
            const tree_rename gone = *it;
            tree_rename_over(gone.bucket, gone.from, gone.to);
        }))
        LOG_WARN("storage: no timer for a folder's rename; its listings wait for its end alone");
}

void storage_run::tree_rename_over(const std::string& bucket, const std::string& from, const std::string& to)
{
    std::erase_if(m_tree_renames, [&](const tree_rename& t) { return t.bucket == bucket && t.from == from && t.to == to; });
    // Each runs again, and waits again where another rename still covers it.
    for (auto& w : std::exchange(m_tree_waiters, {}))
        w();
}

void storage_run::tree_rename_tell(const std::string& bucket, const std::string& from, const std::string& to,
                                   bool begun, std::function<void()> ready)
{
    bytes::writer w;
    w.bytes(bucket);
    w.bytes(from);
    w.bytes(to);
    const std::string body = std::string(begun ? "r" : "u") + w.take();
    if (begun)
        tree_rename_told(bucket, from, to);
    else
        tree_rename_over(bucket, from, to);
    m_node.fs_each(body, [](uint32_t, bool, std::string_view) {}, std::move(ready));
}

// A folder's rename: every key under it, its marker too, renamed in the store, a page of its listing at a time and
// tree_move_inflight of them at once. All of it or none of it: every key is judged before the first is renamed, and a
// rename that fails after that renames back what went before it.
// Each object's rename is a chain of steps on the ring and the shard (its header read and its slot written, a link, a
// commit, the old name removed), so what a folder's rename takes is that chain's wait divided by how many run at once;
// where syncs are made, a journaling file system (XFS, ext4) also folds the many at once into one flush of its log.
// 16 at a time made a folder of 10,000 files 7.9 s over SMB, 128 makes it 0.37 s (share_P76 W7, Z5 wants under one);
// each in flight holds its header's 64 KiB while it is read.
constexpr size_t tree_move_inflight = 128;
struct tree_move
{
    std::shared_ptr<conn>   c;
    fs::share               s;
    std::string             from, to;
    // Judging every key; then renaming them; then, after one failed, renaming back what was renamed.
    enum class step { judging, moving, undoing } now{step::judging};
    // The page being renamed and how far, how many renames are out, and whether any was made.
    std::vector<list_entry> keys;
    size_t                  at{0}, inflight{0};
    bool                    found{false}, moved{false};
    // Why the rename is refused; on the way back, where its listing goes on and whether a key would not go back.
    fs::fs_err              err{fs::fs_err::ok};
    std::string             undo_next;
    bool                    undo_last{false}, stuck{false};
    // Where the rename is written down from its first key to its answer, which a start after a crash ends it by.
    std::string             journal;
    // Every shard knows of it (tree_rename_tell): listings and stats of the two folders wait for its end.
    bool                    told{false};
    // When the shards were last told it runs, which they are again while it does (tree_rename_again_ms).
    int64_t                 told_ms{0};
    std::function<void(fs::fs_err)> cb;
    // The client's answer itself, which cb gives once the table has let go of the folders.
    std::function<void(fs::fs_err)> client;
};

void storage_backing::list_tree(std::shared_ptr<tree_move> t, std::string resume)
{
    list_query q;
    // What is renamed is gone from under its old name, so the renaming reads the first page again each time; the way
    // back reads on past what would not go.
    q.prefix = t->now == tree_move::step::undoing ? t->to : t->from;
    q.max_keys = 1000;
    if (!resume.empty())
    {
        q.resume_at  = resume;
        q.has_resume = true;
    }
    m_run.m_node.list(t->s.bucket, q, [this, t](st r, list_page p)
    {
        if (r != st::ok)
        {
            if (t->now == tree_move::step::moving && t->moved)
            {
                t->err = err_of(r);
                t->now = tree_move::step::undoing;
                tree_journal(*t);
                list_tree(t, {});
                return;
            }
            if (t->now == tree_move::step::undoing)
                t->stuck = true;
            finish_tree(*t, err_of(r));
            return;
        }
        if (t->now == tree_move::step::judging)
        {
            for (const list_entry& e : p.objects)
                if (!may_move(*t, e))
                {
                    end_tree(*t, fs::fs_err::access);
                    return;
                }
            t->found = t->found || !p.objects.empty();
            if (p.truncated)
            {
                list_tree(t, p.resume_at);
                return;
            }
            if (!t->found)
            {
                end_tree(*t, fs::fs_err::not_found);
                return;
            }
            t->now = tree_move::step::moving;
            if (!tree_journal(*t))
            {
                end_tree(*t, fs::fs_err::io);
                return;
            }
            list_tree(t, {});
            return;
        }
        t->undo_next = p.truncated ? p.resume_at : std::string();
        t->undo_last = !p.truncated;
        if (p.objects.empty())
        {
            finish_tree(*t, fs::fs_err::ok);
            return;
        }
        t->keys = std::move(p.objects);
        t->at = 0;
        move_tree(t);
    });
}

bool storage_backing::may_move(const tree_move& t, const list_entry& e)
{
    return m_run.app_allowed(t.c, "DELETE", t.s.bucket, e.key) &&
           m_run.app_allowed(t.c, "PUT", t.s.bucket, t.to + e.key.substr(t.from.size())) &&
           m_run.app_allowed(t.c, "GET", t.s.bucket, e.key, {}, &e.meta);
}

namespace
{
std::string tree_journal_dir(const std::string& store_dir)
{
    return store_dir + "/.fs/tree_moves";
}
}   // namespace

bool storage_backing::tree_journal(tree_move& t)
{
    const std::string dir = tree_journal_dir(m_run.m_store.options().dir);
    if (t.journal.empty())
    {
        const std::string id = socketley::random_hex(8);
        if (id.empty() || (::mkdir((m_run.m_store.options().dir + "/.fs").c_str(), 0700) != 0 && errno != EEXIST) ||
            (::mkdir(dir.c_str(), 0700) != 0 && errno != EEXIST))
            return false;
        // By the shard that renames, which is the one that ends it after a crash.
        t.journal = dir + "/" + std::to_string(m_run.m_store.shard()) + "." + id;
    }
    bytes::writer w;
    w.bytes(t.s.bucket);
    w.bytes(t.from);
    w.bytes(t.to);
    w.flag(t.now == tree_move::step::undoing);
    std::string why;
    if (socketley::replace_file(t.journal, w.take(), socketley::durability::data_and_dir, &why))
        return true;
    LOG_WARN(("storage: a folder's rename is not written down: " + why).c_str());
    return false;
}

void storage_backing::end_tree(tree_move& t, fs::fs_err e)
{
    if (!t.journal.empty())
        ::unlink(t.journal.c_str());
    t.cb(e);
}

std::vector<std::string> storage_backing::tree_moves_left()
{
    // What this shard was renaming when it last ended, and, for the first shard, what shards that are no more were.
    std::vector<std::string> out;
    const std::string dir = tree_journal_dir(m_run.m_store.options().dir);
    if (DIR* d = ::opendir(dir.c_str()))
    {
        while (const dirent* e = ::readdir(d))
        {
            const std::string_view name = e->d_name;
            uint32_t shard = 0;
            const size_t dot = name.find('.');
            if (dot == 0 || dot == std::string_view::npos ||
                std::from_chars(name.data(), name.data() + dot, shard).ptr != name.data() + dot)
                continue;
            if (shard == m_run.m_store.shard() || (m_run.m_store.shard() == 0 && shard >= m_run.m_store.shards()))
                out.push_back(dir + "/" + std::string(name));
        }
        ::closedir(d);
    }
    return out;
}

void storage_backing::resume_tree_moves()
{
    std::vector<std::string>& pending = m_run.m_tree_moves_pending;
    std::vector<std::string> now;
    now.swap(pending);
    for (const std::string& path : now)
    {
        std::string text;
        auto t = std::make_shared<tree_move>();
        bool undoing = false;
        if (!socketley::read_file(path, text, {.missing_ok = false, .max_bytes = 16 * 1024}, nullptr))
        {
            ::unlink(path.c_str());
            continue;
        }
        bytes::reader r(text);
        if (!r.bytes(t->s.bucket, 255) || !r.bytes(t->from, 2048) || !r.bytes(t->to, 2048) || !r.flag(undoing))
        {
            ::unlink(path.c_str());
            continue;
        }
        // As the runtime itself: every key was judged before the rename was written down.
        fs::who w;
        w.protocol = "rpc";
        w.address = "daemon";
        t->c = judge(w, t->s);
        t->journal = path;
        t->found = t->moved = true;
        t->now = undoing ? tree_move::step::undoing : tree_move::step::moving;
        t->err = undoing ? fs::fs_err::io : fs::fs_err::ok;
        // Ended as one a client asked for is: the shards' listings of the two folders wait until it is.
        t->cb = [this, bucket = t->s.bucket, from = t->from, to = t->to](fs::fs_err)
        {
            m_run.tree_rename_tell(bucket, from, to, false, []() {});
        };
        // Once the siblings answer a listing: one that fails now is a shard not up yet, tried again at the next tick.
        list_query probe;
        probe.prefix = t->from;
        probe.max_keys = 1;
        std::weak_ptr<bool> alive = m_run.m_store.alive_token();
        m_run.m_node.list(t->s.bucket, probe, [this, alive, t, path, undoing](st r, list_page)
        {
            if (alive.expired() || !*alive.lock())
                return;
            if (r != st::ok && r != st::no_such_bucket)
            {
                m_run.m_tree_moves_pending.push_back(path);
                return;
            }
            LOG_INFO(("storage: the rename of " + t->s.bucket + "/" + t->from + " to " + t->to +
                      ", under way when the runtime last ended, is " + (undoing ? "taken back" : "ended")).c_str());
            t->told = true;
            t->told_ms = static_cast<int64_t>(m_run.m_store.now_ms());
            m_run.tree_rename_tell(t->s.bucket, t->from, t->to, true, [this, t]() { list_tree(t, {}); });
        });
    }
}

void storage_backing::finish_tree(tree_move& t, fs::fs_err listed)
{
    if (t.now != tree_move::step::undoing)
    {
        end_tree(t, listed);
        return;
    }
    // A key that would not go back (its old name taken meanwhile) leaves the folder in two places, as every rename
    // that failed part way did before: said in the log, under the answer the rename had.
    if (t.stuck)
        LOG_WARN(("storage: the rename of " + t.s.bucket + "/" + t.from + " to " + t.to +
                  " failed and could not all be taken back; both names hold files").c_str());
    end_tree(t, t.err);
}

void storage_backing::move_tree(std::shared_ptr<tree_move> t)
{
    if (const int64_t now = static_cast<int64_t>(m_run.m_store.now_ms()); t->told && now - t->told_ms >= tree_rename_again_ms)
    {
        t->told_ms = now;
        m_run.tree_rename_tell(t->s.bucket, t->from, t->to, true, []() {});
    }
    const bool undoing = t->now == tree_move::step::undoing;
    // The renaming stops at the first key that fails; the way back goes on past one.
    const auto failed = [&t, undoing] { return !undoing && t->err != fs::fs_err::ok; };
    while (t->inflight < tree_move_inflight && t->at < t->keys.size() && !failed())
    {
        const list_entry e = t->keys[t->at++];
        // Back under the name it had, or on under its new one: judged again, since the folder is anyone's to change
        // between its judging and now.
        const std::string dst = undoing ? t->from + e.key.substr(t->to.size()) : t->to + e.key.substr(t->from.size());
        if (!undoing && !may_move(*t, e))
        {
            t->err = fs::fs_err::access;
            break;
        }
        ++t->inflight;
        m_run.m_store.move(t->s.bucket, e.key, dst, false, m_run.origin_of(*t->c), [this, t, e, dst, undoing](st r)
        {
            --t->inflight;
            if (r == st::ok)
            {
                t->moved = t->moved || !undoing;
                m_run.notify_delete(t->s.bucket, e.key);
                m_run.notify_put(t->s.bucket, dst, e.meta);
            }
            // A key whose old name is taken again was put there by someone else since, and stays where it is.
            else if (undoing)
                t->stuck = t->stuck || r != st::precondition_failed;
            else if (t->err == fs::fs_err::ok)
                t->err = err_of(r);
            move_tree(t);
        });
    }
    if (t->inflight != 0 || (t->at < t->keys.size() && !failed()))
        return;
    t->keys.clear();
    if (undoing)
    {
        if (t->undo_last)
            finish_tree(*t, fs::fs_err::ok);
        else
            list_tree(t, t->undo_next);
        return;
    }
    if (t->err != fs::fs_err::ok)
    {
        if (!t->moved)
        {
            end_tree(*t, t->err);
            return;
        }
        t->now = tree_move::step::undoing;
        tree_journal(*t);
    }
    list_tree(t, {});
}

namespace
{
// An SMB rename of a file, as its change is told (change_origin::drive_move): SMB's rename broke the handles other
// clients cache first (handle_table::renaming), and the renamer's lease goes to the new name. Another protocol's
// rename breaks the leases of the file as any change of it does.
change_origin moved_origin(change_origin o, const fs::who& w, bool until_flush)
{
    o.drive_move = w.protocol == "smb";
    o.until_flush = until_flush && w.protocol == "smb";
    return o;
}
}   // namespace

void storage_run::moved_elsewhere(const std::string& bucket, const std::string& from, const std::string& to,
                                  bool after, std::function<void()> done)
{
    const auto live = std::static_pointer_cast<storage_staging>(live_staging(bucket, from));
    if (!live)
    {
        done();
        return;
    }
    if (after)
    {
        live->rekey(to);
        done();
        return;
    }
    if (live->bytes_settled())
    {
        done();
        return;
    }
    // A commit that fails leaves the file as its CREATE made it, which the move then takes, as it would here.
    live->commit([done](fs::fs_err) { done(); });
}

// The other shards told of a file's move (storage_run::moved_elsewhere), `then` once each has answered.
void storage_backing::tell_move(const fs::share& s, const std::string& from, const std::string& to, bool after,
                                std::function<void()> then)
{
    if (m_run.m_store.shards() <= 1 || from.empty() || from.back() == '/')
    {
        then();
        return;
    }
    bytes::writer q;
    q.bytes(s.bucket);
    q.bytes(from);
    q.bytes(to);
    q.flag(after);
    m_run.node().fs_each("m" + q.take(), [](uint32_t, bool, std::string_view) {}, std::move(then));
}

void storage_backing::move(const fs::who& w, const fs::share& s, std::string from, std::string to, bool replace,
                           std::function<void(fs::fs_err)> cb)
{
    // The other shards' stagings of the file first: one writing it commits its bytes before the move, and takes the
    // new name after it (a second client's connection, on another shard, renaming the file a first one writes).
    if (m_run.m_store.shards() <= 1 || from.empty() || from.back() == '/')
    {
        move_here(w, s, std::move(from), std::move(to), replace, std::move(cb));
        return;
    }
    auto alive = m_alive;
    tell_move(s, from, to, false, [this, alive, w, s, from, to, replace, cb = std::move(cb)]() mutable
    {
        if (!*alive)
            return;
        move_here(w, s, from, to, replace, [this, alive, s, from, to, cb](fs::fs_err e)
        {
            if (!*alive)
                return;
            if (e != fs::fs_err::ok)
            {
                cb(e);
                return;
            }
            tell_move(s, from, to, true, [cb]() { cb(fs::fs_err::ok); });
        });
    });
}

void storage_backing::move_here(const fs::who& w, const fs::share& s, std::string from, std::string to, bool replace,
                                std::function<void(fs::fs_err)> cb)
{
    // A file another open of this shard is writing: its bytes are committed first, so what is moved is the file as it
    // is and not the empty object its CREATE made (xfstests generic/001), and the staging follows the file to its new
    // name once moved (storage_staging::rekey).
    if (!from.empty() && from.back() != '/')
        if (const auto live = std::static_pointer_cast<storage_staging>(m_run.live_staging(s.bucket, from));
            live && !live->bytes_settled())
        {
            auto alive = m_alive;
            live->commit([this, alive, w, s, from, to, replace, cb = std::move(cb)](fs::fs_err e) mutable
            {
                if (!*alive)
                    return;
                if (e != fs::fs_err::ok)
                {
                    cb(e);
                    return;
                }
                move_here(w, s, std::move(from), std::move(to), replace, std::move(cb));
            });
            return;
        }
    // Every rename, of a file or a folder, done or refused, into the audit as it is answered.
    cb = [this, w, s, from, to, inner = std::move(cb)](fs::fs_err e)
    {
        if (s.audit)
        {
            fs::audit_record ar;
            ar.action = "rename";
            ar.share = s.name;
            ar.bucket = s.bucket;
            ar.key = from;
            ar.to = to;
            ar.result = fs::name_of(e);
            m_run.audit(w, std::move(ar));
        }
        if (e == fs::fs_err::ok)
            ++(!from.empty() && from.back() == '/' ? m_run.m_c.drive_moves_dir : m_run.m_c.drive_moves_file);
        inner(e);
    };
    const fs::break_proto spoken = fs::break_proto_of(w.protocol);
    auto c = judge(w, s);
    // A name the share's veto hides is not there to rename, nor made by a rename; nor a denied ending.
    if (fs::vetoed(s, from))
    {
        cb(fs::fs_err::not_found);
        return;
    }
    if (fs::vetoed(s, to) || (!from.empty() && from.back() != '/' && fs::ext_denied(s, to)))
    {
        cb(fs::fs_err::access);
        return;
    }
    if (!from.empty() && from.back() == '/')
    {
        if (to.empty() || to.back() != '/')
            to += '/';
        // A share's `worm` holds what lies in its folders under their names.
        if (s.worm_ms > 0)
        {
            ++m_run.m_c.worm_refused;
            cb(fs::fs_err::access);
            return;
        }
        if (from == to || to.starts_with(from) || m_run.m_store.bucket_versioning(s.bucket) != versioning::off)
        {
            // Into itself, or a bucket that keeps versions, whose rename would be a copy of every key.
            cb(from == to ? fs::fs_err::ok : to.starts_with(from) ? fs::fs_err::name_invalid : fs::fs_err::not_supported);
            return;
        }
        auto t = std::make_shared<tree_move>();
        t->c = c;
        t->s = s;
        t->from = from;
        t->to = to;
        t->client = std::move(cb);
        // However it ends once begun, the table lets go of the two folders before the client hears, and every shard
        // lists them again.
        std::weak_ptr<tree_move> weak = t;
        t->cb = [this, s, from, to, client = t->client, weak](fs::fs_err e)
        {
            const auto release = [this, s, from, to, client, e]()
            {
                bytes::writer m;
                m.bytes(s.bucket + '\0' + from);
                m.bytes(s.bucket + '\0' + to);
                m_run.handle_op("E" + m.take(), [e, client](fs::fs_err) { client(e); });
            };
            const auto tm = weak.lock();
            if (tm && tm->told)
                m_run.tree_rename_tell(s.bucket, from, to, false, release);
            else
                release();
        };
        // No folder is renamed while a file under it is open (shard 0's 'T', MS-FSA 2.1.5.15.12), and none onto a
        // folder that is there already, empty or not: Windows refuses both.
        bytes::writer w;
        w.bytes(s.bucket + '\0' + from);
        w.flag(true);
        w.bytes(s.bucket + '\0' + to);
        w.u8(static_cast<uint8_t>(spoken));
        std::weak_ptr<bool> alive = m_run.m_store.alive_token();
        m_run.handle_op("T" + w.take(), [this, alive, t](fs::fs_err e)
        {
            if (alive.expired() || !*alive.lock())
                return;
            // Refused before it began (a file under it open, a rename of either folder in flight): the table holds
            // nothing of it.
            if (e != fs::fs_err::ok)
            {
                t->client(e);
                return;
            }
            list_query probe;
            probe.prefix = t->to;
            probe.max_keys = 1;
            m_run.m_node.list(t->s.bucket, probe, [this, t](st r, list_page p)
            {
                if (r != st::ok || !p.objects.empty() || !p.prefixes.empty())
                {
                    t->cb(r != st::ok ? err_of(r) : fs::fs_err::exists);
                    return;
                }
                // Nor onto a file's name.
                m_run.m_store.stat_object(t->s.bucket, t->to.substr(0, t->to.size() - 1),
                                          [this, t](st r2, const object_meta& there)
                {
                    if (r2 == st::ok && !is_delete_marker(there))
                    {
                        t->cb(fs::fs_err::exists);
                        return;
                    }
                    t->told = true;
                    t->told_ms = static_cast<int64_t>(m_run.m_store.now_ms());
                    m_run.tree_rename_tell(t->s.bucket, t->from, t->to, true, [this, t]() { list_tree(t, {}); });
                });
            });
        });
        return;
    }
    if (!m_run.app_allowed(c, "DELETE", s.bucket, from) || !m_run.app_allowed(c, "PUT", s.bucket, to))
    {
        cb(fs::fs_err::access);
        return;
    }
    // A share that ignores case (share::case_sensitive off, as Windows and macOS clients take it) has one file of a
    // name in any case: a rename onto another file's name in another case collides with it (MS-FSA 2.1.5.15.12), or
    // asked to replace, replaces it; one of the file itself into another case is its rename. Found as SMB's CREATE
    // finds a name (resolve: the case-folded keys of every shard).
    if (s.case_sensitive || from == to)
    {
        move_file(w, c, s, std::move(from), std::move(to), replace, std::move(cb));
        return;
    }
    resolve(w, s, to, [this, w, c, s, from, to, replace, cb](std::string found)
    {
        if (found == to || found == from)
        {
            move_file(w, c, s, from, to, replace, cb);
            return;
        }
        if (!replace)
        {
            cb(fs::fs_err::exists);
            return;
        }
        // Replaced: the other spelling goes first, as a delete of it would take it, and the file takes the name asked.
        remove(w, s, found, false, [this, w, c, s, from, to, cb](fs::fs_err e)
        {
            if (e != fs::fs_err::ok && e != fs::fs_err::not_found)
            {
                cb(e);
                return;
            }
            move_file(w, c, s, from, to, true, cb);
        });
    });
}

void storage_backing::move_file(const fs::who& w, std::shared_ptr<conn> c, const fs::share& s, std::string from,
                                std::string to, bool replace, std::function<void(fs::fs_err)> cb)
{
    // Not onto a folder's name: a file and a folder of one name in one folder is what no client can show. Windows
    // refuses it, as a collision or, asked to replace, as access denied (MS-FSA 2.1.5.15.12).
    list_query folder_probe;
    folder_probe.prefix = to + "/";
    folder_probe.max_keys = 1;
    m_run.m_node.list(s.bucket, folder_probe, [this, w, c, s, from, to, replace, cb](st pr, list_page pp)
    {
        if (pr != st::ok || !pp.objects.empty() || !pp.prefixes.empty())
        {
            cb(pr != st::ok ? err_of(pr) : replace ? fs::fs_err::access : fs::fs_err::exists);
            return;
        }
        m_run.m_store.stat_object(s.bucket, from, [this, w, c, s, from, to, replace, cb](st r, const object_meta& m)
        {
            if (r != st::ok)
            {
                cb(err_of(r));
                return;
            }
            if (!m_run.app_allowed(c, "GET", s.bucket, from, {}, &m) || m_run.worm_refuses(w, s, from, m, "rename"))
            {
                cb(fs::fs_err::access);
                return;
            }
            // A bucket that keeps versions keeps the file's under its old name, which the store's move cannot: the new
            // name is a copy of the file as it is -- its metadata, tags, file id and fs part, so its streams and attributes
            // go with it -- naming the key it came from, and the old name gets a delete marker naming the key it went to,
            // its versions behind it (share_P76 8.2.3): the file's earlier versions are found through the two, and it is
            // not in the recycle view. A body stored sealed, packed or in a tier is not copied so.
            if (m_run.m_store.bucket_versioning(s.bucket) != versioning::off)
            {
                if (is_encrypted(m) || is_compressed(m) || is_tiered(m))
                {
                    cb(fs::fs_err::not_supported);
                    return;
                }
                const auto copy = [this, w, c, s, from, to, cb]()
                {
                    m_run.m_store.open_object(s.bucket, from, 0, [this, w, c, s, from, to, cb](open_result o)
                    {
                        if (o.fd >= 0)
                            m_run.m_loop.close_fd(o.fd);
                        if (o.status != st::ok)
                        {
                            cb(err_of(o.status));
                            return;
                        }
                        object_meta meta;
                        meta.content_type = o.meta.content_type;
                        for (const auto& [k, v] : o.meta.extra)
                            if (k.starts_with("x-amz-meta-") || k == "cache-control" || k == "content-disposition" ||
                                k == "content-encoding" || k == "content-language" || k == "expires")
                                meta.extra.push_back({k, v});
                        set_tags_extra(meta, tags_of(o.meta));
                        // The same file: its id (recorded, or the one its old name gives), under which its streams lie.
                        set_file_id(meta, file_id_of(o.meta, s.bucket, from), file_generation(o.meta));
                        set_fs_extra(meta, o.fs);
                        meta.extra.emplace_back(std::string(moved_from_extra), from);
                        m_run.m_store.copy(s.bucket, from, std::string(), s.bucket, to, std::move(meta),
                                           checksum_algo::none, [this, s, from, to, cb](put_result pr)
                        {
                            if (pr.status != st::ok)
                            {
                                cb(err_of(pr.status));
                                return;
                            }
                            m_run.notify_put(s.bucket, to, pr.meta);
                            // The marker as before (it breaks the old name's leases as a delete does), naming the key.
                            change_origin gone;
                            gone.moved_to = to;
                            m_run.m_store.remove_version(s.bucket, from, {}, [this, s, from, to, cb](remove_result rr)
                            {
                                if (rr.status == st::ok)
                                {
                                    m_run.notify_delete(s.bucket, from);
                                    if (const auto live = std::static_pointer_cast<storage_staging>(
                                            m_run.live_staging(s.bucket, from)))
                                        live->rekey(to);
                                }
                                cb(err_of(rr.status));
                            }, false, std::move(gone));
                        }, moved_origin(m_run.origin_of(*c), w, false), object_store::copy_as::same_file);
                    });
                };
                if (replace)
                {
                    copy();
                    return;
                }
                m_run.m_store.stat_object(s.bucket, to, [copy, cb](st r2, const object_meta& there)
                {
                    if (r2 == st::ok && !is_delete_marker(there))
                        cb(fs::fs_err::exists);
                    else
                        copy();
                });
                return;
            }
            m_run.m_store.move(s.bucket, from, to, replace, moved_origin(m_run.origin_of(*c), w, names_until_flush()),
                               [this, s, from, to, m, cb](st r2)
            {
                if (r2 == st::ok)
                {
                    m_run.notify_delete(s.bucket, from);
                    m_run.notify_put(s.bucket, to, m);
                    if (const auto live = std::static_pointer_cast<storage_staging>(m_run.live_staging(s.bucket, from)))
                        live->rekey(to);
                }
                cb(err_of(r2));
            });
        });
    });
}

namespace
{
// The tightest of the limits on a bucket and the disk under `dir`: its size, and what is left of it.
void space_within(const object_store::space_report& sum, const char* dir, uint64_t tm, uint64_t share_limit,
                  uint64_t share_used, uint64_t& total, uint64_t& free)
{
    struct statvfs v{};
    total = 0;
    free = 0;
    if (::statvfs(dir, &v) == 0)
    {
        total = static_cast<uint64_t>(v.f_blocks) * v.f_frsize;
        free  = static_cast<uint64_t>(v.f_bavail) * v.f_frsize;
    }
    const auto limit = [&](uint64_t lim, uint64_t used)
    {
        if (!lim)
            return;
        total = total ? std::min(total, lim) : lim;
        free  = std::min(free, lim > used ? lim - used : 0);
    };
    limit(sum.bucket_limit, sum.bucket_bytes);
    limit(sum.owner_limit, sum.owner_bytes);
    limit(sum.store_limit, sum.store_bytes);
    limit(tm, sum.bucket_bytes);
    limit(share_limit, share_used);
    free = std::min(free, total);
}
}   // namespace

void storage_backing::space(const fs::who&, const fs::share& s, std::function<void(uint64_t, uint64_t)> cb)
{
    // The tightest of the bucket's quota, its owner's, --max-bytes and the disk under --dir: the size the smallest
    // limit allows, and what is left of each, the least of them (share_P76 6.5, Quota-Anzeige). Every shard holds its
    // share of a limit, so the use is summed over all of them; a file that would pass its own shard's share is
    // refused there all the same.
    // A Time Machine share is a volume of its size, less what its bucket holds: a Mac thins its backups to fit it.
    const uint64_t tm = s.time_machine_bytes;
    // One shard and no share quota: all of it is here, answered now with nothing held for later.
    if (!s.quota_bytes && m_run.m_store.shards() <= 1)
    {
        uint64_t total = 0, free = 0;
        space_within(m_run.m_store.space_of(s.bucket), m_run.m_store.options().dir.c_str(), tm, 0, 0, total, free);
        cb(total, free);
        return;
    }
    auto sum = std::make_shared<object_store::space_report>(m_run.m_store.space_of(s.bucket));
    const std::string dir = m_run.m_store.options().dir;
    // The share's own quota and the bytes under its folder.
    auto shr = std::make_shared<std::pair<uint64_t, uint64_t>>(s.quota_bytes, 0);
    const auto give = [sum, shr, dir, tm, cb]()
    {
        uint64_t total = 0, free = 0;
        space_within(*sum, dir.c_str(), tm, shr->first, shr->second, total, free);
        cb(total, free);
    };
    // A share's quota is its own size, the bytes under its folder counted on every shard.
    if (s.quota_bytes)
    {
        const auto inner = give;
        m_run.share_usage(s, [this, s, sum, shr, inner](uint64_t used)
        {
            shr->second = used;
            if (m_run.m_store.shards() <= 1)
            {
                inner();
                return;
            }
            bytes::writer q;
            q.bytes(s.bucket);
            m_run.node().fs_each("q" + q.take(), [sum](uint32_t, bool ok, std::string_view reply)
            {
                bytes::reader r(reply);
                uint64_t b = 0, o = 0, st = 0;
                if (ok && r.u64(b) && r.u64(o) && r.u64(st))
                {
                    sum->bucket_bytes += b;
                    sum->owner_bytes += o;
                    sum->store_bytes += st;
                }
            }, inner);
        });
        return;
    }
    if (m_run.m_store.shards() <= 1)
    {
        give();
        return;
    }
    bytes::writer q;
    q.bytes(s.bucket);
    m_run.node().fs_each("q" + q.take(), [sum](uint32_t, bool ok, std::string_view reply)
    {
        bytes::reader r(reply);
        uint64_t b = 0, o = 0, st = 0;
        if (ok && r.u64(b) && r.u64(o) && r.u64(st))
        {
            sum->bucket_bytes += b;
            sum->owner_bytes += o;
            sum->store_bytes += st;
        }
    }, give);
}

// ─── The port ───────────────────────────────────────────────────────────────

bool storage_run::nfs_start(std::string& err)
{
    // Every shard serves NFS, each client's state on one of them (nfs_listener.h).
    nfs::nfs_config cfg;
    cfg.shard = static_cast<uint32_t>(m_store.shard());
    // The key filehandles are sealed with, kept in <dir>/.fs/fh.key (0600) so a handle holds across restarts.
    const std::string dir = m_store.options().dir + "/.fs";
    const std::string path = dir + "/fh.key";
    if (::mkdir(dir.c_str(), 0700) != 0 && errno != EEXIST)
    {
        err = "storage: --nfs: cannot make " + dir + ": " + std::strerror(errno);
        return false;
    }
    // One key for every shard: made by whichever shard comes first, linked into place whole (link() never replaces),
    // and read by all of them, the first too, so none ever seals with a key another does not have.
    char key[32];
    int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0)
    {
        char fresh[32];
        if (RAND_bytes(reinterpret_cast<unsigned char*>(fresh), sizeof fresh) != 1)
        {
            err = "storage: --nfs: no random bytes for the filehandle key";
            return false;
        }
        const std::string tmp = path + ".new" + std::to_string(m_store.shard());
        const int w = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        const bool written = w >= 0 && ::write(w, fresh, sizeof fresh) == static_cast<ssize_t>(sizeof fresh) &&
                             ::fsync(w) == 0;
        if (w >= 0)
            ::close(w);
        ::OPENSSL_cleanse(fresh, sizeof fresh);
        if (!written || (::link(tmp.c_str(), path.c_str()) != 0 && errno != EEXIST))
        {
            ::unlink(tmp.c_str());
            err = "storage: --nfs: cannot write " + path + ": " + std::strerror(errno);
            return false;
        }
        ::unlink(tmp.c_str());
        fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    }
    const ssize_t got = fd >= 0 ? ::read(fd, key, sizeof key) : -1;
    if (fd >= 0)
        ::close(fd);
    if (got != static_cast<ssize_t>(sizeof key))
    {
        err = "storage: --nfs: " + path + " is not a key of 32 bytes; remove it to have one made (every NFS "
              "client then mounts again)";
        return false;
    }
    cfg.fh_key.assign(key, sizeof key);
    cfg.records_path = dir + "/nfs-clients." + std::to_string(m_store.shard());
    if (const std::string domains(m_owner.get_domain()); !domains.empty())
        cfg.domain = domains.substr(0, domains.find(','));
    ::OPENSSL_cleanse(key, sizeof key);
    cfg.write_verifier.resize(8);
    if (RAND_bytes(reinterpret_cast<unsigned char*>(cfg.write_verifier.data()), 8) != 1)
        cfg.write_verifier = std::to_string(m_store.now_ms()).substr(0, 8);
    cfg.write_verifier.resize(8, '\0');
    // The same at every start, as a client that meets the server again after a restart expects.
    cfg.server_owner = hex_encode(crypto::hmac_sha256("socketley nfs server owner",
                                                      std::string(m_owner.get_name()) + '\0' + m_store.options().dir))
                           .substr(0, 32);
    const size_t max_conns = m_owner.get_max_connections() ? m_owner.get_max_connections() : 1024;
    // With --tls, RPC-over-TLS (RFC 9289) on the same port; with --ca, clients by their certificates.
    m_nfs = std::make_shared<nfs::listener>(m_loop, m_owner, *m_fs_backing, std::move(cfg), max_conns, m_tls.get());
    m_nfs->set_on_accept([this] { arm_sweep(); });
    const uint16_t port = m_owner.nfs_port();
    const std::string host = m_owner.nfs_host();
    std::string why;
    if (!m_nfs->listen(host.empty() ? std::string(m_owner.get_bind_address()) : host, port, why))
    {
        err = "storage: --nfs " + std::to_string(port) + ": " + why +
              storage_instance::low_port_note(port);
        m_nfs.reset();
        return false;
    }
    if (m_store.shards() > 1)
    {
        const std::string name(m_owner.get_name());
        if (!m_nfs->listen_handover(static_cast<uint32_t>(m_store.shard()), m_store.shards(),
                                    [name](uint32_t s) { return storage_instance::nfs_shard_socket(name, s); }, why))
            LOG_WARN(("storage " + name + ": NFS connections are not handed between shards -- " + why).c_str());
    }
    return true;
}

bool storage_run::ftp_start(std::string& err)
{
    // One shard serves FTP: a session's passive port is that worker's (ftp_listener.h).
    if (m_store.shard() != 0)
        return true;
    ftp::ftp_config cfg;
    cfg.guests = m_owner.get_anonymous();
    if (const share_set* file = current_shares(); file && file->ftp_ports_lo)
    {
        cfg.ports_lo = file->ftp_ports_lo;
        cfg.ports_hi = file->ftp_ports_hi;
    }
    const size_t max_conns = m_owner.get_max_connections() ? m_owner.get_max_connections() : 1024;
    m_ftp = std::make_shared<ftp::listener>(m_loop, m_owner, *m_fs_backing, cfg, max_conns, m_tls.get());
    m_ftp->set_on_accept([this] { arm_sweep(); });
    for (const bool implicit : {false, true})
    {
        const uint16_t port = m_owner.ftp_port(implicit);
        if (!port)
            continue;
        const std::string host = m_owner.ftp_host(implicit);
        std::string why;
        if (!m_ftp->listen(host.empty() ? std::string(m_owner.get_bind_address()) : host, port, implicit, why))
        {
            err = std::string("storage: ") + (implicit ? "--ftps " : "--ftp ") + std::to_string(port) + ": " + why +
                  storage_instance::low_port_note(port);
            m_ftp->stop();
            return false;
        }
    }
    return true;
}

bool storage_run::fs_start(std::string& err)
{
    const uint16_t port = m_owner.smb_port();
    const bool ftp = m_owner.ftp_port(false) || m_owner.ftp_port(true);
    if (!port && !m_owner.smb_quic() && !m_owner.nfs_port() && !m_owner.sftp_port() && !ftp)
        return true;
    m_fs_backing = std::make_shared<storage_backing>(*this);
    if (m_store.shard() == 0)
        publish_dns_sd();
    if (m_owner.nfs_port() && !nfs_start(err))
        return false;
    if (!sftp_start(err))
        return false;
    if (ftp && !ftp_start(err))
        return false;
    if (!port && !m_owner.smb_quic())
        return true;
    smb::server_config cfg;
    std::string name(m_owner.get_name());
    for (char& ch : name)
        ch = static_cast<char>(ch >= 'a' && ch <= 'z' ? ch - 32 : ch);
    cfg.netbios_name = name.substr(0, 15);
    const std::string domains(m_owner.get_domain());
    cfg.dns_name = domains.substr(0, domains.find(','));
    // The same on every shard and at every start, as a client that meets the name again expects.
    const std::string g = crypto::hmac_sha256("socketley smb server guid", std::string(m_owner.get_name()) + '\0' +
                                                                            m_store.options().dir);
    for (size_t i = 0; i < cfg.guid.size(); ++i)
        cfg.guid[i] = g.size() > i ? static_cast<uint8_t>(g[i]) : 0x5c;
    cfg.guests = m_owner.get_anonymous();
    cfg.encrypt_required = m_owner.smb_seal();
    cfg.start_time = 116444736000000000ull + static_cast<uint64_t>(m_store.now_ms()) * 10000;
    cfg.shard = static_cast<uint8_t>(m_store.shard());
    m_smb_counters = std::make_shared<smb::smb_counters>();
    cfg.counters = m_smb_counters;
    cfg.durable = std::make_shared<smb::durable_table>();
    cfg.sid_names = std::make_shared<smb::rpc::sid_names>();
    // A node of a cluster is one of the DFS targets of its shares: by its first --domain, else its NetBIOS name.
    if (!m_cluster_hosts.empty())
    {
        cfg.dfs_targets.push_back(cfg.dns_name.empty() ? cfg.netbios_name : cfg.dns_name);
        cfg.dfs_targets.insert(cfg.dfs_targets.end(), m_cluster_hosts.begin(), m_cluster_hosts.end());
    }
    // The persistent opens a worker before this one left, opened again and parked for their clients.
    if (const std::string fsdir = m_store.options().dir + "/.fs"; ::mkdir(fsdir.c_str(), 0700) == 0 || errno == EEXIST)
    {
        cfg.durable->path = fsdir + "/handles." + std::to_string(m_store.shard());
        smb::connection::restore_persistent(cfg, *m_fs_backing, m_store.now_ms());
    }
    // --max-connections bounds it when given; otherwise a thousand drives per shard, far past a household or an office.
    const size_t max_conns = m_owner.get_max_connections() ? m_owner.get_max_connections() : 1024;
    m_smb = std::make_shared<smb::listener>(m_loop, m_owner, *m_fs_backing, cfg, max_conns);
    m_smb->set_on_accept([this] { arm_sweep(); });
    // A large answer's AES runs on the hash pool's threads, so a shard's reads are not one core's AES.
    if (m_hash.enabled())
    {
        m_smb->set_offload([this](std::function<void()> work, std::function<void()> done)
        {
            m_hash.submit(m_hash.next_lane(), std::move(work), std::move(done));
        });
        // A frame that came in is checked there only with cores to spare beside the shards' loops: where every core
        // runs a loop, the pool's threads take them from the loops and the handoffs cost more than they free (signed
        // writes, 4 shards on 4 cores: 1,850 -> 1,319 MB/s).
        if (event_loop::helper_cpu_count() > m_store.shards())
            m_smb->set_check_offload([this](std::function<void()> work, std::function<void()> done)
            {
                m_hash.submit(m_hash.next_lane(), std::move(work), std::move(done));
            });
    }
    // Without --tls, SMB over QUIC comes from the entrance, through a node only this user can reach; one shard
    // binds it, as a node has one listener, and every shard's work reaches the store the same way.
    if (m_owner.smb_quic() && !m_owner.get_tls() && m_owner.get_shard_index() == 0)
    {
        std::string why;
        const std::string node = storage_instance::smb_relay_socket(m_owner.get_name());
        if (node.empty() || !m_smb->listen_relay(node, why))
            LOG_WARN(("storage " + std::string(m_owner.get_name()) + ": SMB over QUIC is not relayed from the "
                      "entrance -- " + (node.empty() ? std::string("no node directory") : why)).c_str());
    }
    // `--smb quic` alone: the drive is the QUIC endpoint's or the entrance's, which give it its connections.
    if (!port)
        return true;
    std::string why;
    std::string host = m_owner.smb_host();
    // --smb mesh:<node>:<port>: the node's two addresses in its network, which it keeps in its state once it joined
    // (shared/net/mesh_whois); bound before its interface is up, as --bind mesh:<node> is.
    if (const std::string node = m_owner.smb_mesh(); !node.empty())
    {
        socketley::ip_block v4, v6;
        if (!socketley::net::node_addresses(node, v4, v6))
        {
            err = "storage: --smb mesh:" + node + ":" + std::to_string(port) + " is the address of the mesh node \"" +
                  node + "\" of this machine, and no node of that name has joined";
            m_smb.reset();
            return false;
        }
        char a4[INET_ADDRSTRLEN] = {}, a6[INET6_ADDRSTRLEN] = {};
        ::inet_ntop(AF_INET, v4.addr, a4, sizeof a4);
        if (v6.family)
            ::inet_ntop(AF_INET6, v6.addr, a6, sizeof a6);
        if (!m_smb->listen_mesh(a4, a6, port, why))
        {
            err = "storage: --smb mesh:" + node + ":" + std::to_string(port) + ": " + why;
            m_smb.reset();
            return false;
        }
        host = a4;
    }
    else if (!m_smb->listen(host.empty() ? std::string(m_owner.get_bind_address()) : host, port, why))
    {
        err = "storage: --smb " + std::to_string(port) + ": " + why +
              storage_instance::low_port_note(port);
        m_smb.reset();
        return false;
    }
    // Every connection of one client served by one shard, so a client that comes back finds its durable handles.
    if (m_store.shards() > 1)
    {
        std::string bwhy;
        const std::string name(m_owner.get_name());
        if (!m_smb->listen_handover(static_cast<uint32_t>(m_store.shard()), m_store.shards(),
                                    [name](uint32_t s) { return storage_instance::smb_shard_socket(name, s); }, bwhy))
            LOG_WARN(("storage " + name + ": SMB connections are not handed between shards -- " + bwhy).c_str());
    }
    // Told on the local link (mDNS/DNS-SD) by one shard, unless the drive listens on loopback alone: Finder, GNOME,
    // KDE and Android apps find it; a Time Machine share is offered as one.
    const std::string bound = host.empty() ? std::string(m_owner.get_bind_address()) : host;
    if (m_store.shard() == 0 && !socketley::net::bind_loopback(bound) && bound != "localhost")
    {
        std::string name = cfg_name_for_mdns();
        std::vector<socketley::mdns::service> svcs;
        svcs.push_back({name, "_smb._tcp", port, {}});
        svcs.push_back({name, "_device-info._tcp", 0, {"model=Xserve"}});
        std::vector<std::string> disks;
        if (const share_set* file = current_shares())
            for (const share_rule& r : file->shares)
                if (r.time_machine_bytes && (r.protocols & share_smb))
                    disks.push_back("dk" + std::to_string(disks.size()) + "=adVN=" + r.name + ",adVF=0x82");
        if (!disks.empty())
        {
            disks.insert(disks.begin(), "sys=waMa=0,adVF=0x100");
            svcs.push_back({name, "_adisk._tcp", 9, disks});
        }
        // The resolver's responder (shared/net/mdns), on its own thread: this machine's name and these services.
        m_mdns = std::make_unique<socketley::mdns::responder>();
        std::string mwhy;
        if (!m_mdns->start(name, mwhy))
        {
            LOG_INFO(("storage " + std::string(m_owner.get_name()) + ": not told on the local link: " + mwhy).c_str());
            m_mdns.reset();
        }
        else
            m_mdns->set_services(std::move(svcs));
        // And in Windows' "Network" (WS-Discovery): the server's NetBIOS name in its workgroup, under an endpoint id
        // made of the server's GUID, the same at every start.
        static constexpr char hexd[] = "0123456789abcdef";
        std::string uuid = "urn:uuid:";
        for (size_t i = 0; i < 16; ++i)
        {
            if (i == 4 || i == 6 || i == 8 || i == 10)
                uuid += '-';
            uuid += hexd[cfg.guid[i] >> 4];
            uuid += hexd[cfg.guid[i] & 15];
        }
        m_wsd = std::make_unique<socketley::wsd::responder>(m_loop, this, m_owner);
        std::string wwhy;
        if (!m_wsd->start(cfg.netbios_name, cfg.netbios_domain, uuid, wwhy))
        {
            LOG_INFO(("storage " + std::string(m_owner.get_name()) + ": not shown in Windows' Network: " + wwhy).c_str());
            m_wsd.reset();
        }
    }
    return true;
}

void storage_run::publish_dns_sd()
{
    // DNS-SD in the zone of the first --domain (RFC 6763 11, unicast): a dns runtime serving it gives Finder and
    // avahi's browse domains these services, so a Mac sees the drives where mDNS does not reach.
    std::string d(m_owner.get_domain());
    d = d.substr(0, d.find(','));
    if (d.empty())
        return;
    const std::string inst = cfg_name_for_mdns();
    std::string rec = "b._dns-sd._udp." + d + ". 3600 IN PTR " + d + ".\n" +
                      "lb._dns-sd._udp." + d + ". 3600 IN PTR " + d + ".\n";
    const auto service = [&](std::string_view type, uint16_t port, const std::vector<std::string>& txt)
    {
        const std::string t = std::string(type) + "." + d + ".";
        const std::string name = inst + "." + t;
        rec += "_services._dns-sd._udp." + d + ". 3600 IN PTR " + t + "\n";
        rec += t + " 3600 IN PTR " + name + "\n";
        if (port)
            rec += name + " 3600 IN SRV 0 0 " + std::to_string(port) + " " + d + ".\n";
        std::string t_rec;
        for (const std::string& x : txt)
            t_rec += " \"" + x + "\"";
        rec += name + " 3600 IN TXT" + (t_rec.empty() ? std::string(" \"\"") : t_rec) + "\n";
    };
    if (const uint16_t p = m_owner.smb_port())
    {
        service("_smb._tcp", p, {});
        std::vector<std::string> disks;
        if (const share_set* file = current_shares())
            for (const share_rule& r : file->shares)
                if (r.time_machine_bytes && (r.protocols & share_smb))
                    disks.push_back("dk" + std::to_string(disks.size()) + "=adVN=" + r.name + ",adVF=0x82");
        if (!disks.empty())
        {
            disks.insert(disks.begin(), "sys=waMa=0,adVF=0x100");
            service("_adisk._tcp", 9, disks);
        }
        service("_device-info._tcp", 0, {"model=Xserve"});
    }
    if (const uint16_t p = m_owner.nfs_port())
        service("_nfs._tcp", p, {"path=/"});
    if (const uint16_t p = m_owner.ftp_port(false))
        service("_ftp._tcp", p, {"path=/"});
    if (const uint16_t p = m_owner.effective_port(); p && m_tls)
        service("_webdavs._tcp", p, {"path=/~dav/"});
    else if (p)
        service("_webdav._tcp", p, {"path=/~dav/"});
    if (!dns_feed::write_records(m_owner.get_name(), rec))
        LOG_WARN(("storage: the drives' DNS-SD records could not be written for " + d).c_str());
    m_dns_sd = true;
}

std::string storage_run::cfg_name_for_mdns() const
{
    // The host's name on the link: the first label of the first --domain, else the runtime's name.
    const std::string d(m_owner.get_domain());
    std::string n = d.empty() ? std::string(m_owner.get_name()) : d.substr(0, d.find_first_of(".,"));
    for (char& c : n)
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'))
            c = (c >= 'A' && c <= 'Z') ? static_cast<char>(c + 32) : '-';
    return n.empty() ? std::string("socketley") : n;
}

// ─── Script hooks of the drives ─────────────────────────────────────────────

bool storage_backing::hooks_sessions() const
{
    return m_run.drive_hooked("on_session");
}

void storage_backing::admit_session(const fs::who& w, std::function<void(bool)> cb)
{
    m_run.drive_hook_session(w, std::move(cb));
}

bool storage_backing::hooks_files() const
{
    return m_run.drive_hooked("on_file");
}

void storage_backing::admit_file(const fs::who& w, const fs::share& s, const file_ask& a, std::function<void(bool)> cb)
{
    m_run.drive_hook_file(w, s, a, std::move(cb));
}

// ─── Streams of files that are gone ─────────────────────────────────────────

void storage_run::sweep_orphan_streams()
{
    // A stream younger than a day may belong to a file still being made (its staging not committed yet).
    const int64_t before = static_cast<int64_t>(m_store.now_ms()) - m_orphan_age_ms;
    for (const bucket_info& b : m_store.buckets())
    {
        const std::string bucket = b.name;
        m_store.stream_fids(bucket, before, [this, bucket](st s, std::vector<uint64_t> fids)
        {
            if (s != st::ok || m_stopped)
                return;
            for (const uint64_t fid : fids)
            {
                if (!m_store.key_of_id(bucket, fid).empty())
                    continue;
                if (m_store.shards() <= 1)
                {
                    m_store.streams_drop(bucket, fid);
                    continue;
                }
                struct seen
                {
                    bool found{false};
                    bool all{true};
                };
                auto sn = std::make_shared<seen>();
                bytes::writer q;
                q.bytes(bucket);
                q.u64(fid);
                m_node.fs_each("i" + q.take(), [sn](uint32_t, bool ok, std::string_view reply)
                {
                    sn->all = sn->all && ok;
                    sn->found = sn->found || !reply.empty();
                }, [this, sn, bucket, fid]()
                {
                    if (!sn->found && sn->all && !m_stopped)
                    {
                        LOG_INFO(("storage: the streams of a file gone from bucket " + bucket + " removed").c_str());
                        m_store.streams_drop(bucket, fid);
                    }
                });
            }
        });
    }
}

// ─── The drives' stats (share_P76 8.7) ──────────────────────────────────────

std::string storage_run::drive_stats()
{
    std::string out;
    const auto line = [&out](std::string_view k, uint64_t v)
    {
        out.append(k).append(":").append(std::to_string(v)).append("\n");
    };
    std::vector<smb::session_view> sessions;
    std::vector<smb::open_view> opens;
    if (m_smb)
        m_smb->describe(sessions, opens);
    line("share_smb_sessions", sessions.size());
    line("share_smb_opens", opens.size());
    if (const smb::smb_counters* c = m_smb_counters.get())
    {
        static constexpr std::string_view ops[] = {"negotiate", "session_setup", "logoff", "tree_connect",
                                                   "tree_disconnect", "create", "close", "flush", "read", "write",
                                                   "lock", "ioctl", "cancel", "echo", "query_directory",
                                                   "change_notify", "query_info", "set_info", "oplock_break"};
        for (size_t i = 0; i < c->ops.size(); ++i)
            if (c->ops[i])
                line(std::string("share_smb_op_") + std::string(ops[i]), c->ops[i]);
        for (const auto& [code, n] : c->errors)
        {
            char hex[9];
            std::snprintf(hex, sizeof hex, "%08x", code);
            line(std::string("share_smb_err_") + hex, n);
        }
        line("share_smb_bytes_read", c->bytes_read);
        line("share_smb_bytes_written", c->bytes_written);
        line("share_smb_login_ok_ntlm", c->logins_ntlm_ok);
        line("share_smb_login_ok_guest", c->logins_guest_ok);
        line("share_smb_login_fail_ntlm", c->logins_ntlm_fail);
        line("share_smb_login_fail_guest", c->logins_guest_fail);
        line("share_smb_login_ok_kerberos", c->logins_kerberos_ok);
        line("share_smb_login_fail_kerberos", c->logins_kerberos_fail);
        // cause/proto, the second label's value behind the '/' (metric_catalog's label2).
        for (uint8_t why = 0; why < fs::break_causes; ++why)
            for (uint8_t spoke = 0; spoke < fs::break_protos; ++spoke)
                if (c->breaks[why][spoke])
                    line(std::string("share_breaks_") + std::string(fs::break_cause_names[why]) + '/' +
                             std::string(fs::break_proto_names[spoke]),
                         c->breaks[why][spoke]);
        line("share_smb_compressed_in", c->compressed_in);
        line("share_smb_compressed_out", c->compressed_out);
        line("share_smb_channels_bound", c->channels_bound);
        line("share_smb_relayed_to_shard", c->relayed_to_shard);
        static constexpr std::string_view ciphers[] = {"", "aes_128_ccm", "aes_128_gcm", "aes_256_ccm", "aes_256_gcm"};
        for (size_t i = 1; i < c->sealed_in.size(); ++i)
        {
            if (c->sealed_in[i])
                line(std::string("share_smb_sealed_in_") + std::string(ciphers[i]), c->sealed_in[i]);
            if (c->sealed_out[i])
                line(std::string("share_smb_sealed_out_") + std::string(ciphers[i]), c->sealed_out[i]);
        }
    }
    smb::smb_gauges g;
    if (m_smb)
        m_smb->gauges(g);
    line("share_smb_credits", g.credits);
    line("share_notify_watchers", g.watchers);
    // The table in use is shard 0's; the others' hold none, so the sum over the shards is the drives'.
    line("share_locks", m_handles.range_count());
    line("share_commits_ok", m_c.drive_commits_ok);
    line("share_commits_conflict", m_c.drive_commits_conflict);
    line("share_commits_quota", m_c.drive_commits_quota);
    line("share_commits_failed", m_c.drive_commits_failed);
    line("share_commits_in_place", m_c.drive_commits_in_place);
    line("share_commits_rename", m_c.drive_commits_rename);
    line("share_commits_stream", m_c.drive_commits_stream);
    line("share_rename_nobase", m_c.drive_rename_nobase);
    line("share_rename_rule", m_c.drive_rename_rule);
    line("share_rename_shape", m_c.drive_rename_shape);
    line("share_rename_journal", m_c.drive_rename_journal);
    line("share_rename_refused", m_c.drive_rename_refused);
    line("share_durable_journaled", m_c.drive_durable_journaled);
    line("share_durable_held", m_store.durable_held());
    const auto t = m_store.totals();
    line("av_clean", m_c.av_clean);
    line("av_found", m_c.av_found);
    line("av_unscanned", m_c.av_unscanned);
    line("share_audit_lines", m_c.audit_lines);
    line("share_worm_refused", m_c.worm_refused);
    line("share_moves_file", m_c.drive_moves_file);
    line("share_moves_dir", m_c.drive_moves_dir);
    line("share_moves_dir_unheld", m_c.drive_moves_dir_unheld);
    line("share_moves_clone", t.copies_cloned);
    line("share_moves_ranged", t.copies_ranged);
    line("share_moves_pumped", t.copies_pumped);
    uint64_t staged = 0;
    for (const auto& [k, wp] : m_live_stagings)
        if (const auto sp = wp.lock())
            staged += sp->size();
    line("share_staged_bytes", staged);
    m_c.drive_commit_latency.put(out, "share_commit_latency");
    return out;
}

// ─── `socketley <storage> shares|sessions|opens|disconnect` ─────────────────

std::string storage_run::drive_verb_part(const std::vector<std::string>& words)
{
    const std::string& v = words.front();
    const std::string shard = std::to_string(m_store.shard());
    std::string out;
    const auto row = [&out](std::initializer_list<std::string_view> fields)
    {
        bool first = true;
        for (const std::string_view f : fields)
        {
            if (!first)
                out += '\x1f';
            first = false;
            out += f;
        }
        out += '\n';
    };
    if (v == "shares")
    {
        // Shard 0 says them, for every shard reads the same file.
        if (m_store.shard() != 0)
            return {};
        if (const share_set* file = current_shares())
            for (const share_rule& r : file->shares)
            {
                std::string set;
                const auto add = [&set](std::string_view x)
                {
                    set += set.empty() ? "" : " ";
                    set += x;
                };
                if (r.read_only)
                    add("read_only");
                if (r.guest)
                    add("guest");
                if (r.persistent)
                    add("persistent");
                if (!r.browseable)
                    add("no-browseable");
                if (r.case_sensitive)
                    add("case=sensitive");
                if (r.recycle_name != "#recycle")
                    add(r.recycle_name.empty() ? std::string("no-recycle_name") : "recycle_name=" + r.recycle_name);
                if (r.versions_ms != share_rule{}.versions_ms)
                    add("versions=" + std::to_string(r.versions_ms / 1000) + "s");
                if (r.protocols != 0xFF)
                {
                    std::string ps;
                    for (const auto& [bit, name] : {std::pair{share_smb, "smb"}, {share_nfs, "nfs"}, {share_sftp, "sftp"},
                                                    {share_ftp, "ftp"}, {share_webdav, "webdav"}})
                        if (r.protocols & bit)
                            ps += (ps.empty() ? "" : ",") + std::string(name);
                    add("protocols=" + ps);
                }
                if (!r.squash.empty())
                    add("squash=" + r.squash);
                if (!r.tls_user.empty())
                    add("tls_user=" + std::to_string(r.tls_user.size()) + " names");
                if (!r.from.empty())
                    add("from=" + std::to_string(r.from.size()) + " blocks");
                for (const share_rule::mesh_from& m : r.from_mesh)
                    add("from=mesh:" + m.node + (m.tag.empty() ? std::string() : "/" + m.tag));
                if (r.bind_user_mesh)
                    add("bind_user=mesh");
                if (r.mesh_login)
                    add("mesh_login");
                if (r.audit != share_audit_writes)
                    add(r.audit == share_audit_off ? "no-audit" : "audit=all");
                if (!r.av)
                    add("no-av");
                if (r.worm_ms)
                    add("worm=" + std::to_string(r.worm_ms / 86400000) + "d");
                if (!r.veto.empty())
                    add("veto=" + std::to_string(r.veto.size()) + " names");
                if (!r.extensions_denied.empty())
                    add("extensions_denied=" + std::to_string(r.extensions_denied.size()));
                if (r.hide_dot)
                    add("hide_dot");
                if (r.max_file)
                    add("max_file=" + std::to_string(r.max_file >> 20) + "M");
                if (r.home)
                    add("home");
                if (r.recycle_days)
                    add("recycle=" + std::to_string(r.recycle_days) + "d");
                if (r.quota_bytes)
                    add("quota=" + std::to_string(r.quota_bytes >> 20) + "M");
                row({r.name, r.bucket, r.prefix.empty() ? "/" : r.prefix, set.empty() ? "-" : set});
            }
        else
            for (const bucket_info& b : m_store.buckets())
                row({b.name, b.name, "/", "-"});
        return out;
    }
    // The audit's latest lines on this shard, the ring's current file and the one before it read from their ends.
    if (v == "audit")
    {
        const std::string path = m_store.options().dir + "/.fs/audit." + shard;
        std::string text;
        for (const std::string& p : {path + ".1", path})
        {
            const int fd = ::open(p.c_str(), O_RDONLY | O_CLOEXEC);
            if (fd < 0)
                continue;
            struct stat sb{};
            if (::fstat(fd, &sb) == 0 && sb.st_size > 0)
            {
                const off_t want = std::min<off_t>(sb.st_size, 1 << 20);
                std::string chunk(static_cast<size_t>(want), '\0');
                const ssize_t n = ::pread(fd, chunk.data(), chunk.size(), sb.st_size - want);
                chunk.resize(n > 0 ? static_cast<size_t>(n) : 0);
                // A line cut by the start of the read is not one.
                if (want < sb.st_size)
                    chunk.erase(0, chunk.find('\n') == std::string::npos ? chunk.size() : chunk.find('\n') + 1);
                text += chunk;
            }
            ::close(fd);
        }
        // The lines still gathered for their write (audit_soon) are the newest.
        text += m_audit_queue;
        if (text.size() > (1u << 20))
            text.erase(0, text.find('\n', text.size() - (1u << 20)) + 1);
        return text;
    }
    std::vector<smb::session_view> sessions;
    std::vector<smb::open_view> opens;
    if (m_smb)
        m_smb->describe(sessions, opens);
    if (v == "sessions")
    {
        for (const smb::session_view& x : sessions)
        {
            char id[17], since[32] = "-";
            std::snprintf(id, sizeof id, "%016llx", static_cast<unsigned long long>(x.id));
            // began_ms counts from 1601, as FILETIME does.
            if (const int64_t ms = static_cast<int64_t>(x.began_ms) - 11644473600000LL; ms > 0)
            {
                const time_t t = static_cast<time_t>(ms / 1000);
                tm g{};
                gmtime_r(&t, &g);
                std::strftime(since, sizeof since, "%Y-%m-%d %H:%M:%S", &g);
            }
            const std::string dialect = std::to_string(x.dialect >> 8) + "." + std::to_string((x.dialect >> 4) & 15) +
                                        ((x.dialect & 15) ? "." + std::to_string(x.dialect & 15) : "");
            row({shard, id, x.guest ? "(guest)" : x.user, x.address, dialect, x.sealed ? "sealed" : "signed",
                 std::to_string(x.opens), since, x.device.empty() ? "-" : x.device});
        }
        return out;
    }
    if (v == "opens")
    {
        for (const smb::open_view& x : opens)
        {
            char id[17];
            std::snprintf(id, sizeof id, "%016llx", static_cast<unsigned long long>(x.session));
            std::string lease;
            if (x.cached & 1)
                lease += 'R';
            if (x.cached & 4)
                lease += 'W';
            if (x.cached & 2)
                lease += 'H';
            row({shard, id, x.user, x.share, x.key + (x.stream.empty() ? "" : ":" + x.stream),
                 x.directory ? "dir" : x.writable ? "rw" : "r", lease.empty() ? "-" : lease});
        }
        return out;
    }
    if (v == "disconnect")
        return std::to_string(words.size() == 2 && m_smb ? m_smb->disconnect(words[1]) : 0);
    // A share's snapshots are shard 0's to make and to say.
    if (v == "snapshot")
        return m_store.shard() == 0 ? snapshot_verb(words) : std::string();
    if (v == "snapshots")
    {
        if (m_store.shard() != 0)
            return {};
        for (const share_snapshot& s : current_snapshots())
        {
            if (words.size() >= 2 && words[1] != "--tsv" && s.share != words[1])
                continue;
            char at[32] = "-";
            const time_t t = static_cast<time_t>(s.at_ms / 1000);
            tm g{};
            if (gmtime_r(&t, &g))
                std::strftime(at, sizeof at, "%Y-%m-%d %H:%M:%S", &g);
            row({s.share, s.name, at, s.bucket, s.prefix.empty() ? "/" : s.prefix});
        }
        return out;
    }
    return {};
}

std::string storage_run::drive_verb_join(const std::vector<std::string>& words, const std::vector<std::string>& parts)
{
    const std::string& v = words.front();
    if (v == "snapshot")
    {
        std::string out;
        for (const std::string& p : parts)
            out += p;
        return out.empty() ? std::string() : out + "\n";
    }
    if (v == "disconnect")
    {
        if (words.size() != 2)
            return "error: disconnect <session id|user|address>";
        size_t n = 0;
        for (const std::string& p : parts)
            n += static_cast<size_t>(std::strtoull(p.c_str(), nullptr, 10));
        return "disconnected " + std::to_string(n) + (n == 1 ? " connection\n" : " connections\n");
    }
    if (v == "audit")
        return audit_join(words, parts);
    // `--tsv`: the rows as they are, tab-separated and without a head, for the dashboard.
    if (std::find(words.begin(), words.end(), "--tsv") != words.end())
    {
        std::string out;
        for (const std::string& p : parts)
            for (const char ch : p)
                out += ch == '\x1f' ? '\t' : ch;
        return out;
    }
    std::vector<std::vector<std::string>> rows;
    if (v == "shares")
        rows.push_back({"NAME", "BUCKET", "FOLDER", "SETTINGS"});
    else if (v == "sessions")
        rows.push_back({"SHARD", "SESSION", "USER", "ADDRESS", "DIALECT", "SECURITY", "OPENS", "SINCE (UTC)", "DEVICE"});
    else if (v == "snapshots")
        rows.push_back({"SHARE", "NAME", "AT (UTC)", "BUCKET", "FOLDER"});
    else
        rows.push_back({"SHARD", "SESSION", "USER", "SHARE", "PATH", "MODE", "LEASE"});
    for (const std::string& p : parts)
        for (size_t at = 0; at < p.size();)
        {
            const size_t nl = std::min(p.find('\n', at), p.size());
            std::vector<std::string> fields;
            for (size_t f = at; f <= nl;)
            {
                const size_t sep = std::min(p.find('\x1f', f), nl);
                fields.emplace_back(p.substr(f, sep - f));
                f = sep + 1;
            }
            rows.push_back(std::move(fields));
            at = nl + 1;
        }
    if (rows.size() == 1)
        return v == "shares" ? "no shares\n" : v == "sessions" ? "no sessions\n" : v == "snapshots" ? "no snapshots\n"
                                                                                                : "no open files\n";
    std::vector<size_t> width;
    for (const auto& r : rows)
        for (size_t c = 0; c < r.size(); ++c)
        {
            if (width.size() <= c)
                width.push_back(0);
            width[c] = std::max(width[c], r[c].size());
        }
    std::string out;
    for (const auto& r : rows)
    {
        for (size_t c = 0; c < r.size(); ++c)
        {
            out += r[c];
            if (c + 1 < r.size())
                out.append(width[c] - r[c].size() + 2, ' ');
        }
        out += '\n';
    }
    return out;
}

}   // namespace socketley::storage
