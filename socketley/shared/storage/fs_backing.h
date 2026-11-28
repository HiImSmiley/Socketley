#pragma once
// What the file protocols ask of the store, and nothing more: the line between shared/storage/fs_* and the storage
// runtime (share_P76 14, "Grenze"). runtime/storage/storage_fs.cpp answers it with the object store, its policies
// and its users; a unit or fuzz target answers it from memory. Every call answers once, through its callback, on the
// loop that asked, and may answer before it returns.
#include <openssl/crypto.h>
#include <openssl/rand.h>

#include <cstdint>
#include <fnmatch.h>
#include <cstring>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "fs_handles.h"
#include "fs_names.h"
#include "fs_time.h"
#include "fs_session.h"
#include "fs_types.h"
#include "../crypto/ntlm.h"

namespace socketley::fs
{

// What an NTLMv2 sign-in's check found: the session key both ends share, and for one an idp's drive password held,
// the account, the device's sid and when it was given.
// A Kerberos sign-in (an AP-REQ in SPNEGO) as the backing took it: who, the session's key (the whole GSS key), the
// mutual-authentication answer to send back, or the error token to tell the client.
struct kerberos_check
{
    bool        ok{false};
    std::string key;
    // The encryption type of `key`, which GSS's per-message tokens (NFS's RPCSEC_GSS) are made under.
    int32_t     key_etype{0};
    std::string answer;
    std::string error_token;
    std::string account, username, principal;
    int64_t     issued_ms{0};
};

struct ntlm_check
{
    bool        ok{false};
    std::string key;
    std::string account, sid, username;
    int64_t     issued_ms{0};
};

// What a share's file grants its user beside IAM and the bucket's policy (read: read and list; write: also write and
// remove; admin: anything), applied to requests through that share only.
inline constexpr uint8_t grant_read = 1, grant_write = 2, grant_admin = 4;

// A share as a client sees it: its name, the bucket and the key prefix it stands for, and what it lets be done.
struct share
{
    std::string name;
    std::string bucket;
    std::string prefix;
    bool        read_only{false};
    bool        guest_ok{false};
    std::string comment;
    // Shown when a client lists the shares; a hidden one is still reached by its name.
    bool        browseable{true};
    // What it grants the user it was listed for (grant_*).
    uint8_t     grants{0};
    // Names are looked up as they are written: a share for Linux clients (`case = sensitive`); otherwise a name
    // that is not there is looked up again ignoring case, as Windows and macOS clients expect.
    bool        case_sensitive{false};
    // The recycle view's name at the share's root (`recycle_name`, "#recycle" by default): the files whose latest
    // version is a delete marker, where they were; empty in a bucket that keeps no versions or with `off`.
    std::string recycle{};
    // A guest may write too (`guest = on` with `write = *`); a guest only reads otherwise.
    bool        guest_writes{false};
    // `versions`: a user's commits of a file within this long make one version (0 every commit its own).
    int64_t     versions_ms{0};
    // `commit_after`: the quiet that commits a file still open for writing.
    int64_t     commit_after_ms{1000};
    // `time_machine`: the size a Mac's Time Machine sees as the volume, 0 for a share that is none.
    uint64_t    time_machine_bytes{0};
    // `squash`: the user an NFS client of the share is (fs::who::user for its requests).
    std::string squash{};
    // Where squash is a user's name rather than an access key, the source of that name (fs::who::account): "mesh:<node>"
    // for the mesh user a client's address belongs to (share_P76 5.4), judged by name as an idp account is.
    std::string squash_account{};
    // `audit`: 0 nothing goes into the audit, 1 its changes, 2 its opens for reading too.
    uint8_t     audit{1};
    // `worm`: how long a file written through the share can be neither overwritten nor removed, 0 for no hold.
    int64_t     worm_ms{0};
    // `veto`: globs of names (any part of a path) that are not shown and cannot be made; `extensions_denied`: the
    // endings, lower case, a file may not be written with; `hide_dot`: a name beginning with '.' is shown hidden;
    // `max_file`: the largest file, 0 for the store's own bound.
    std::vector<std::string> veto{};
    std::vector<std::string> denied_ext{};
    bool        hide_dot{false};
    uint64_t    max_file{0};
    // `quota`: the share's size, which its files together may not pass (0: none of its own).
    uint64_t    quota_bytes{0};
    // `from` names the addresses it is offered to: its owner placed the clients there (a scanner), which may then use
    // a protocol without TLS (plain FTP).
    bool        from_named{false};
    // `persistent = on`: SMB's opens of it may be persistent (CONTINUOUS_AVAILABILITY).
    bool        persistent{false};
};

// Whether a name on the way to `key`, below the share's folder, is one its `veto` hides.
inline bool vetoed(const share& s, std::string_view key)
{
    if (s.veto.empty())
        return false;
    if (key.starts_with(s.prefix))
        key.remove_prefix(s.prefix.size());
    while (!key.empty())
    {
        const size_t slash = key.find('/');
        const std::string part(key.substr(0, slash));
        key = slash == std::string_view::npos ? std::string_view{} : key.substr(slash + 1);
        if (part.empty())
            continue;
        for (const std::string& g : s.veto)
            if (::fnmatch(g.c_str(), part.c_str(), s.case_sensitive ? 0 : FNM_CASEFOLD) == 0)
                return true;
    }
    return false;
}

// Whether the file `key` ends in an extension the share's `extensions_denied` names.
inline bool ext_denied(const share& s, std::string_view key)
{
    if (s.denied_ext.empty() || key.empty() || key.back() == '/')
        return false;
    const size_t slash = key.rfind('/');
    const std::string_view name = slash == std::string_view::npos ? key : key.substr(slash + 1);
    const size_t dot = name.rfind('.');
    if (dot == std::string_view::npos || dot + 1 == name.size())
        return false;
    std::string ext(name.substr(dot + 1));
    for (char& c : ext)
        if (c >= 'A' && c <= 'Z')
            c = static_cast<char>(c - 'A' + 'a');
    for (const std::string& e : s.denied_ext)
        if (e == ext)
            return true;
    return false;
}

// What a key is: a file, a folder (its marker or what lies under it), or nothing.
// A key_of_id that asks for no particular generation of the file.
inline constexpr uint32_t any_generation = 0;

struct node
{
    fs_err      err{fs_err::not_found};
    bool        directory{false};
    uint64_t    size{0};
    // The modify time every protocol shows: the one a client set (x-amz-meta-mtime), else when the bytes were written.
    int64_t     mtime_ms{0};
    // The nanoseconds past mtime_ms a client set (NTFS's 100 ns, Linux's ns), so robocopy and rsync -t find it the same.
    uint32_t    mtime_sub_ns{0};
    // When the object itself was last written, whatever time a client set: what a change counter is made of (NFS's
    // change attribute), so a file set back to an older time still reads as changed. 0 where it is mtime_ms.
    int64_t     version_ms{0};
    std::string etag;
    // Stable while the object is the same one, which a protocol's file id is made from.
    uint64_t    file_id{0};
    // What tells this file from another one later known by file_id (a file deleted and made again under its name,
    // whose id is its name's): kept in an NFS filehandle beside the id, never 0 where the backing gives one.
    uint32_t    generation{0};
    // What the file layer keeps beside the bytes (the header's fs part): Windows attributes, when any were set, and
    // the creation, last access and change times as FILETIMEs, each kept where its bit in times_set (time_created ..)
    // is (the last write is mtime_ms).
    bool        has_attrs{false};
    uint32_t    attrs{0};
    int64_t     created_ft{0};
    int64_t     accessed_ft{0};
    int64_t     changed_ft{0};
    uint8_t     times_set{0};
    // The Finder's 32 bytes of FinderInfo, from its AFP_AfpInfo stream; empty for a file with none.
    std::string finder;
    // A symbolic link's target ("rel:" or "abs:" and the path with '/' between names), empty for a file that is none.
    std::string link;
    // A POSIX mode and owner NFS, SFTP or SMB3 POSIX set (shown back as they were set; the rights are the share's).
    bool        has_posix{false};
    uint32_t    mode{0}, uid{0}, gid{0};
};

// The largest named stream a file keeps (the store's stream area holds it whole).
inline constexpr uint64_t stream_max = 64ull << 20;

// Who a file is shown to belong to and who may do what with it, which SMB's Security Descriptor is computed from
// (grant_* bits): the bucket's owner (empty for the default owner), the caller's id and what it may do with the key
// (IAM, the bucket's policy and the share together), and the users and `group:<name>`s the share file names, "*" for
// every signed-in user.
struct rights_view
{
    std::string owner;
    std::string caller;
    uint8_t     caller_grants{0};
    std::vector<std::pair<std::string, uint8_t>> named;
};

// One version of a file (fs_versions): what Previous Versions, `@GMT` and the recycle view are made of.
struct version_entry
{
    std::string id;
    int64_t     mtime_ms{0};
    uint64_t    size{0};
    std::string etag;
    // A delete marker: the file was removed then.
    bool        deleted{false};
    bool        latest{false};
    // The key the version is kept under, where it is one of an earlier name the file was renamed from in a bucket
    // that keeps versions; empty for the file's own key.
    std::string key;
};

struct entry
{
    // The name under the folder, a folder's without its slash.
    std::string name;
    node        n;
};

class handle;

// A run of a file's bytes the kernel can send from (sendfile), or zeros (fd -1): its own descriptor, which the taker
// closes, where in that descriptor's file the run begins, and its length.
struct file_piece
{
    int      fd{-1};
    uint64_t from{0};
    uint64_t len{0};
};

// A file being written at any offset until it is committed as an object.
class staging
{
public:
    virtual ~staging() = default;
    virtual void write(uint64_t off, std::string_view data, std::function<void(fs_err)> cb) = 0;
    // The same of bytes `keep` holds until the write is done, which need not be copied for it.
    virtual void write_kept(uint64_t off, std::string_view data, std::shared_ptr<const void> keep,
                            std::function<void(fs_err)> cb)
    {
        (void)keep;
        write(off, data, std::move(cb));
    }
    virtual void truncate(uint64_t size, std::function<void(fs_err)> cb) = 0;
    virtual uint64_t size() const = 0;
    // The modify time its file has now in `ns` (since 1970, negative before): one a client set while it was open, else
    // its last write's; false for none (nothing written through it). What a stat of a file another open is writing
    // shows, with size(), until the commit.
    virtual bool mtime_ns(int64_t& ns) const
    {
        (void)ns;
        return false;
    }
    // The same as a FILETIME and the ns past its 100, which holds a time past 2262 as a client set it.
    virtual bool mtime_ft(int64_t& ft, uint8_t& sub) const
    {
        int64_t ns = 0;
        if (!mtime_ns(ns))
            return false;
        ft = filetime_of_ns(ns);
        sub = static_cast<uint8_t>(ns - (ft - filetime_1970) * 100);
        return true;
    }
    // A write through a handle whose writes move the file's time: a time a client set before is past, the write's
    // is the file's (a handle that set one moves nothing, MS-FSA 2.1.5.14.2).
    virtual void time_moved() {}
    // The file's modify time held at `ft`: a handle's that fixed it, its own writes after leaving it there.
    virtual void time_is(int64_t ft, uint8_t sub) { (void)ft, (void)sub; }
    // Something of the file changed that is no write (its allocation): its change time is now, its modify time as
    // it was; and that change time, false for none.
    virtual void attr_changed() {}
    // Its folder's directory leases were broken for what it holds now (an SMB SET_INFO EOF, at once, as Windows breaks
    // them): its commit breaks them again only for a change made after.
    virtual void folder_told() {}
    virtual bool ctime_ft(int64_t& ft) const
    {
        (void)ft;
        return false;
    }
    virtual void read(uint64_t off, uint32_t len, std::function<void(fs_err, std::string)> cb) = 0;
    // The same into the `len` bytes at `dst`, which outlive the call: how many it read, 0 past the end.
    virtual void read_into(uint64_t off, uint32_t len, char* dst, std::function<void(fs_err, uint32_t)> cb)
    {
        read(off, len, [dst, cb = std::move(cb)](fs_err e, std::string got)
        {
            std::memcpy(dst, got.data(), got.size());
            cb(e, static_cast<uint32_t>(got.size()));
        });
    }
    // `len` bytes at `from` of the file `src` holds open written at `off`, as write() puts them, but copied by the file
    // system itself (a clone on one that shares extents): a server-side copy that moves no byte through the process.
    // fs_err::not_supported, having written nothing, where the two are not files it can copy between; the caller
    // copies through memory then.
    virtual void copy_from(std::shared_ptr<handle> src, uint64_t from, uint64_t len, uint64_t off,
                           std::function<void(fs_err)> cb)
    {
        (void)src, (void)from, (void)len, (void)off;
        cb(fs_err::not_supported);
    }
    // Made the object at its key, unless the key changed since the staging began from it (fs_err::conflict).
    virtual void commit(std::function<void(fs_err)> cb) = 0;
    // The same for a file made and not yet written, which a create makes visible at once: nothing synced, since the
    // commit at its close syncs the file and its folder, and a crash before it leaves the file there empty or not at
    // all, as a create no one synced is on a disk. A backing that cannot tell commits as commit() does.
    virtual void commit_visible(std::function<void(fs_err)> cb) { commit(std::move(cb)); }
    // A file made by this open and not yet written, seen by the drives' stat and listings from now on as it grows,
    // and by S3 once it is committed; by default commit_visible(), whose object every protocol sees.
    virtual void show_open(std::function<void(fs_err)> cb) { commit_visible(std::move(cb)); }
    // The bytes written so far made durable, no new version made of them (an NFS COMMIT, a FILE_SYNC WRITE): the
    // ranges written since the last such call into a journal beside the object, synced once, no digest taken. The
    // version comes with the next commit() (a CLOSE, a quiet spell) or, should another reader or opener come first, the
    // store's own (the key is materialized before it is served); a start makes it from the journal. A backing that
    // cannot keep such a journal commits as commit() does.
    virtual void make_durable(std::function<void(fs_err)> cb) { commit(std::move(cb)); }
    // Committed and not written since: what it holds is the key's object, which a reader reads from the store.
    virtual bool settled() const { return false; }
    // Its bytes committed and none written or cut since (its times and attributes may be ahead of the object still):
    // a reader reads them from the store, where a write of another protocol over the key (an S3 PUT) replaced them.
    virtual bool bytes_settled() const { return settled(); }
    // [off, off + len), within the size, made a hole that reads zeros (FSCTL_SET_ZERO_DATA, NFS DEALLOCATE);
    // not_supported where the file cannot hold one, which the caller then writes zeros over.
    virtual void zero(uint64_t off, uint64_t len, std::function<void(fs_err)> cb)
    {
        (void)off, (void)len;
        cb(fs_err::not_supported);
    }
    // The ranges of [off, off + len) that hold data, the rest holes (FSCTL_QUERY_ALLOCATED_RANGES, SEEK_DATA);
    // not_supported where they cannot be told, which the caller answers as all data.
    virtual void allocated(uint64_t off, uint64_t len,
                           std::function<void(fs_err, std::vector<std::pair<uint64_t, uint64_t>>)> cb)
    {
        (void)off, (void)len;
        cb(fs_err::not_supported, {});
    }
};

// A key held open: its share modes against every other open of it until the handle goes, and its bytes as they were
// when it was opened, readable whatever then becomes of the key (removed, renamed, written over by another client).
class handle
{
public:
    virtual ~handle() = default;
    // Empty past the end; a folder's, or a file made by the open, has none.
    virtual void read(uint64_t off, uint32_t len, std::function<void(fs_err, std::string)> cb) = 0;
    // The same into the `len` bytes at `dst`, which outlive the call: how many it read.
    virtual void read_into(uint64_t off, uint32_t len, char* dst, std::function<void(fs_err, uint32_t)> cb)
    {
        read(off, len, [dst, cb = std::move(cb)](fs_err e, std::string got)
        {
            std::memcpy(dst, got.data(), got.size());
            cb(e, static_cast<uint32_t>(got.size()));
        });
    }
    // The open now names `key`, a rename it made, which its share modes and locks follow.
    virtual void renamed(std::string key) = 0;
    // [off, off + len) of the bytes this open reads, clamped to the file's size, as runs of plain files: what a protocol
    // sends with sendfile. fs_err::not_supported where they are in no plain file (sealed, packed, in a tier), which the
    // caller reads into memory then.
    virtual void file_pieces(uint64_t off, uint64_t len, std::function<void(fs_err, std::vector<file_piece>)> cb)
    {
        (void)off, (void)len;
        cb(fs_err::not_supported, {});
    }
    // The size another open's writes on this shard have given the file, committed or not, when one is writing it.
    virtual bool staged_size(uint64_t& size) const = 0;
    // Byte-range locks: every range of `ranges` locked or none (lock_conflict), or with `unlock` each given up in
    // order (not_locked at the first this open does not hold as it names it).
    virtual void lock(std::vector<range_req> ranges, bool unlock, std::function<void(fs_err)> cb) = 0;
    // `give_up` given up and `take` locked in their place (handle_table::relock): at once where the backing can,
    // else as an unlock and then a lock, which another lock may come between.
    virtual void relock(std::vector<range_req> give_up, std::vector<range_req> take, std::function<void(fs_err)> cb)
    {
        if (give_up.empty())
        {
            if (take.empty())
                cb(fs_err::ok);
            else
                lock(std::move(take), false, std::move(cb));
            return;
        }
        lock(std::move(give_up), true, [this, take = std::move(take), cb = std::move(cb)](fs_err e) mutable
        {
            if (e != fs_err::ok || take.empty())
            {
                cb(e);
                return;
            }
            lock(std::move(take), false, std::move(cb));
        });
    }
    // Whether a read (or a write) of `len` bytes at `off` through this open meets another's lock, as this shard
    // knows them; every shard knows a lock before its LOCK is answered.
    virtual bool blocked(uint64_t off, uint64_t len, bool write) const = 0;
    // Where a break of this open's lease is told, as shard 0 decides it, for the protocol to tell its client.
    virtual void on_break(std::function<void(const lease_break&)> fn) = 0;
    // The client acknowledged a break of this open's lease, caching `state` now.
    virtual void ack(uint32_t state, std::function<void(fs_err)> cb) = 0;
    // A rename through this open is about to be made: every other client's lease of the file gives up the handles it
    // caches first (fs_err::breaking while they are acknowledged, asked again once a lease changes).
    virtual void renaming(std::function<void(fs_err)> cb) = 0;
    // The same for a rename that replaces `to` (a key of the same bucket): while another open of `to` is there, the
    // handles its leases cache are broken and the rename refused (fs_err::access), as Windows refuses it (smbtorture
    // smb2.lease.v2_rename_target_overwrite).
    virtual void renaming_onto(std::string to, std::function<void(fs_err)> cb)
    {
        (void)to;
        renaming(std::move(cb));
    }
    // Where another open's ask to have this open's writes committed comes, `done` called once they are.
    virtual void on_flush(std::function<void(std::function<void()> done)> fn) = 0;
    // A write, a size change or a byte-range lock through this open: every other client's cache of the file ends.
    virtual void written() = 0;
    // written() for a change that is no WRITE of bytes (a SET_INFO of the size or the allocation), which the breaks
    // it makes are counted as.
    virtual void changed(break_cause cause)
    {
        (void)cause;
        written();
    }
    // The file is delete-pending (on) or no longer (off): every new open of it is refused until its last open closes
    // (MS-FSA 2.1.5.14.3). not_supported where the backing keeps no such state, and the caller removes at its close.
    virtual void set_delete_pending(bool on, std::function<void(fs_err)> cb)
    {
        (void)on;
        cb(fs_err::not_supported);
    }
    // The client closed this open: `remove_now` when it was the last open of a delete-pending file, which the caller
    // then removes; `kept` false where the backing keeps no such state. After this the handle holds nothing.
    virtual void closing(std::function<void(bool remove_now, bool kept)> cb) { cb(false, false); }
    // After closing() of a named stream's open: whether it was the last open of that stream set to be removed, which
    // the caller then removes (`remove_now` is its file's).
    virtual bool stream_removed() const { return false; }
};

class backing
{
public:
    virtual ~backing() = default;

    // The shares `w` may see, and the NT hash a user signs in to SMB with (empty when none may be had).
    virtual std::vector<share> shares(const who& w) = 0;
    virtual std::string nt_hash(std::string_view user) = 0;
    // Whether a password from `w.address` may be checked now: 0 yes, counted as a failure until signed_in says it
    // held; the seconds the address is barred for after failing too often on any shard; -1 when it cannot be told.
    virtual void may_sign_in(const who& w, std::function<void(int64_t barred)> cb)
    {
        (void)w;
        cb(0);
    }
    virtual void signed_in(const who& w, bool held) { (void)w, (void)held; }
    // A signed-in session ended by its client (SMB LOGOFF), for the audit.
    virtual void signed_out(const who& w) { (void)w; }
    // `mesh_login = on` (share_P76 5.4): a guest sign-in from `w`'s address made the session of the mesh user it belongs
    // to, as the user's name and its source (who::user, who::account); false where no share says so or the address
    // has no user.
    virtual bool mesh_login_of(const who& w, std::string& user, std::string& account)
    {
        (void)w, (void)user, (void)account;
        return false;
    }
    // A script's word (Lua on_session, on_file): whether a signed-in session may go on, whether a file may be opened
    // as asked; allowed where there is none, and asked only when hooks_*() says there is.
    struct file_ask
    {
        std::string key;
        bool write{false}, remove{false}, create{false}, directory{false};
    };
    // Kerberos: whether this backing accepts tickets (a keytab of its idp), and an AP-REQ token taken.
    virtual bool kerberos_ready() { return false; }
    virtual void accept_kerberos(const who& w, std::string token, std::function<void(kerberos_check)> cb)
    {
        (void)w, (void)token;
        cb({});
    }
    // IAKerb: a client's KDC message (AS-REQ, TGS-REQ) carried to the KDC the backing signs in with, and its answer.
    virtual void kdc_proxy(const who& w, std::string request, std::function<void(bool ok, std::string reply)> cb)
    {
        (void)w, (void)request;
        cb(false, {});
    }
    virtual bool hooks_sessions() const { return false; }
    virtual void admit_session(const who& w, std::function<void(bool)> cb) { (void)w, cb(true); }
    virtual bool hooks_files() const { return false; }
    virtual void admit_file(const who& w, const share& s, const file_ask& a, std::function<void(bool)> cb)
    {
        (void)w, (void)s, (void)a;
        cb(true);
    }
    // An NTLMv2 AUTHENTICATE `a` against the CHALLENGE's `challenge`: by the NT hash nt_hash() gives, or wherever else
    // the backing keeps a user's (an idp's drive passwords), answered once.
    virtual void check_ntlm(const who& w, const ntlm::authenticate& a, std::string challenge,
                            std::function<void(ntlm_check)> cb)
    {
        (void)w;
        ntlm_check c;
        const std::string nt = nt_hash(a.user);
        c.ok = !nt.empty() && ntlm::verify(a, ntlm::ntowf_v2(nt, a.user, a.domain), challenge, c.key);
        cb(std::move(c));
    }
    // The uid and gid a user's files are shown with where a protocol shows owners as numbers (SMB3 POSIX, SFTP):
    // the credentials file's `uid` and `gid`, 1000 and 1000 where it says none.
    virtual void ids_of(const who& w, uint32_t& uid, uint32_t& gid)
    {
        (void)w;
        uid = gid = 1000;
    }
    // A password a client sent whole (FTP's PASS, SSH's password) checked as check_ntlm checks one: an NTLMv2 proof
    // made of it here, so whatever keeps the user's NT hash (this backing's secrets, an idp's drive passwords) says.
    virtual void check_password(const who& w, std::string user, std::string password, std::function<void(ntlm_check)> cb)
    {
        ntlm::authenticate a;
        a.user = std::move(user);
        a.domain = "WORKGROUP";
        std::string challenge(8, '\0'), client(8, '\0');
        if (RAND_bytes(reinterpret_cast<unsigned char*>(challenge.data()), 8) != 1 ||
            RAND_bytes(reinterpret_cast<unsigned char*>(client.data()), 8) != 1)
        {
            cb({});
            return;
        }
        a.nt_response = ntlm::client_response(ntlm::nt_hash(password), a.user, a.domain, challenge, client, 0);
        OPENSSL_cleanse(password.data(), password.size());
        if (a.nt_response.empty())
        {
            cb({});
            return;
        }
        check_ntlm(w, a, std::move(challenge), std::move(cb));
    }
    // Whether `w`'s sign-in still holds: its user one of the backing's, an account check_ntlm gave not disabled or
    // signed out, its device not revoked. True for a guest.
    virtual bool still_signed_in(const who& w) { (void)w; return true; }
    // Whether the backing has as much work out to its other shards as a protocol may start: a new request waits
    // (backpressure on its client) until `when_uncongested`'s callback, which runs once room is back, while work
    // already begun goes on, so what it waits for is never what holds the room.
    virtual bool congested() const { return false; }
    // How many requests of its clients a protocol listener may have begun at once, each of which may ask the other
    // shards something: past it, the next waits for one to be answered.
    virtual size_t request_budget() const { return SIZE_MAX; }
    virtual void when_uncongested(std::function<void()> fn) { fn(); }

    virtual void stat(const who& w, const share& s, std::string key, std::function<void(node)> cb) = 0;
    // The modify time of `key` while an open on this shard is writing it (staging::mtime_ft), false where none is:
    // what every handle of the file shows until that open's commit, as stat does.
    virtual bool live_mtime(const share& s, const std::string& key, int64_t& ft, uint8_t& sub)
    {
        (void)s, (void)key, (void)ft, (void)sub;
        return false;
    }
    // The same for its change time (staging::ctime_ft).
    virtual bool live_ctime(const share& s, const std::string& key, int64_t& ft)
    {
        (void)s, (void)key, (void)ft;
        return false;
    }
    // ─── Versions (fs_versions) ─────────────────────────────────────────────
    // A file's versions, newest first, in a bucket that keeps them (one entry, its latest, in one that does not);
    // across a rename, those of the names it had before too, each with the key it is kept under.
    virtual void versions(const who& w, const share& s, std::string key,
                          std::function<void(fs_err, std::vector<version_entry>)> cb)
    {
        (void)w, (void)s, (void)key;
        cb(fs_err::not_supported, {});
    }
    // The times the share's files changed at, newest first, at most `max` of them spread over the whole span
    // (share_P76: 128 for ENUMERATE_SNAPSHOTS), each a whole second: what a client may ask the state at.
    virtual void snapshots(const who& w, const share& s, size_t max, std::function<void(fs_err, std::vector<int64_t>)> cb)
    {
        (void)w, (void)s, (void)max;
        cb(fs_err::not_supported, {});
    }
    // The moments of the share's named snapshots (`socketley <storage> snapshot`), newest first; none by default.
    virtual std::vector<int64_t> named_snapshots(const share& s)
    {
        (void)s;
        return {};
    }
    // The version `key` had at `at_ms` (the newest made at or before it): not_found where there was none or a delete
    // marker; with its node as a stat gives it.
    virtual void version_at(const who& w, const share& s, std::string key, int64_t at_ms,
                            std::function<void(fs_err, version_entry, node)> cb)
    {
        (void)w, (void)s, (void)key, (void)at_ms;
        cb(fs_err::not_supported, {}, {});
    }
    // Bytes of one version, as read_into reads the latest.
    virtual void read_version(const who& w, const share& s, std::string key, std::string version_id, uint64_t off,
                              uint32_t len, char* dst, std::function<void(fs_err, uint32_t)> cb)
    {
        (void)w, (void)s, (void)key, (void)version_id, (void)off, (void)len, (void)dst;
        cb(fs_err::not_supported, 0);
    }
    // The files of `folder` (a key ending in '/', "" the share's root) whose latest version is a delete marker, as
    // the recycle view lists them, each with the version a restore brings back; and the folders under it, each as its
    // key ending in '/' with an empty version.
    virtual void removed(const who& w, const share& s, std::string folder,
                         std::function<void(fs_err, std::vector<std::pair<std::string, version_entry>>)> cb)
    {
        (void)w, (void)s, (void)folder;
        cb(fs_err::not_supported, {});
    }
    virtual void rights(const who& w, const share& s, std::string key, std::function<void(fs_err, rights_view)> cb)
    {
        (void)w, (void)s, (void)key;
        cb(fs_err::not_supported, {});
    }
    // A committed file's data ranges, as staging::allocated tells a staging's.
    virtual void allocated(const who& w, const share& s, std::string key, uint64_t off, uint64_t len,
                           std::function<void(fs_err, std::vector<std::pair<uint64_t, uint64_t>>)> cb)
    {
        (void)w, (void)s, (void)key, (void)off, (void)len;
        cb(fs_err::not_supported, {});
    }
    // Every version of `key` removed, so nothing of it is left to restore: a delete in the recycle view. Only a file
    // whose latest version is a delete marker (not_found otherwise).
    virtual void purge(const who& w, const share& s, std::string key, std::function<void(fs_err)> cb)
    {
        (void)w, (void)s, (void)key;
        cb(fs_err::not_supported);
    }
    // The files and folders of `folder` (a key ending in '/', "" the share's root) as they were at `at_ms`: each key's
    // newest version made at or before it, unless that is a delete marker (a folder opened at a time, Previous
    // Versions, a @GMT path). A folder is listed while any version is kept under it.
    virtual void list_at(const who& w, const share& s, std::string folder, int64_t at_ms, size_t max,
                         std::function<void(fs_err, std::vector<entry>)> cb)
    {
        (void)w, (void)s, (void)folder, (void)at_ms, (void)max;
        cb(fs_err::not_supported, {});
    }
    // `version_id` of `key` made its latest again: a delete marker in front of it removed, or its bytes copied over
    // whatever is newer.
    virtual void restore(const who& w, const share& s, std::string key, std::string version_id,
                         std::function<void(fs_err)> cb)
    {
        (void)w, (void)s, (void)key, (void)version_id;
        cb(fs_err::not_supported);
    }

    // A file's times and Windows attributes as SMB's FileBasicInformation sets them: the creation, access and change
    // times `t` has (its write time is set_written's); `attrs` with `set_attrs` (FILE_ATTRIBUTE_*); kept in the
    // header's fs part.
    virtual void set_basics(const who& w, const share& s, std::string key, const time_set& t, bool set_attrs,
                            uint32_t attrs, std::function<void(fs_err)> cb)
    {
        (void)w, (void)s, (void)key, (void)t, (void)set_attrs, (void)attrs;
        cb(fs_err::not_supported);
    }
    // `key`'s attributes count as changed though none was set anew (a rename's handle closed): its folder's watchers
    // of attributes are told, every shard's. Nothing where the backing keeps no watches.
    virtual void attributes_touched(const who& w, const share& s, std::string key)
    {
        (void)w, (void)s, (void)key;
    }
    // A file's last write time as a client sets it (SMB FileBasicInformation's LastWriteTime, SFTP's and NFS's mtime,
    // scp -p, rsync -t, WebDAV's getlastmodified), as a FILETIME and the ns past its 100 (`written_sub`, 0 to 99, where
    // a protocol of ns gave them): kept as the object's x-amz-meta-mtime (rclone's
    // key and form) and shown by every protocol and S3 as the file's modify time; a file open for writing takes it into
    // the commit it makes, and keeps it past the writes of that open; a later write of the bytes is the time of the
    // write again (share_P76 6.1, Zeiten).
    virtual void set_written(const who& w, const share& s, std::string key, int64_t written_ft, uint8_t written_sub,
                             std::function<void(fs_err)> cb)
    {
        (void)w, (void)s, (void)key, (void)written_ft, (void)written_sub;
        cb(fs_err::not_supported);
    }
    // A child's change its folder's directory leases are broken for now, but for the changer's own (w.parent_lease),
    // where the change itself goes in later (an SMB SET_INFO EOF into a staging); a backing without them ignores it.
    virtual void folder_changed(const who& w, const share& s, const std::string& key, break_cause cause)
    {
        (void)w, (void)s, (void)key, (void)cause;
    }
    // set_basics' times (no attributes) and set_written's together, as SFTP's and NFS's atime and mtime and SMB's
    // FileBasicInformation set them, those `t` has: a backing that keeps both in one place writes it once.
    virtual void set_times(const who& w, const share& s, std::string key, const time_set& t,
                           std::function<void(fs_err)> cb)
    {
        set_basics(w, s, key, t.basics(), false, 0, [this, w, s, key, t, cb](fs_err e)
        {
            if ((e != fs_err::ok && e != fs_err::not_supported) || !t.has(time_written))
            {
                cb(e);
                return;
            }
            set_written(w, s, key, t.written_ft, t.written_sub, cb);
        });
    }
    // A file's POSIX mode and owner kept in the header's fs part, `set_mode` and `set_owner` saying which: what
    // `chmod`, `chown`, `cp -a`, `rsync -a` and `tar -p` set over NFS and SFTP, shown back as they set it, while what
    // the file's users may do stays the share's and IAM's.
    virtual void set_posix(const who& w, const share& s, std::string key, bool set_mode, uint32_t mode, bool set_owner,
                           uint32_t uid, uint32_t gid, std::function<void(fs_err)> cb)
    {
        (void)w, (void)s, (void)key, (void)set_mode, (void)mode, (void)set_owner, (void)uid, (void)gid;
        cb(fs_err::not_supported);
    }
    // A file made a symbolic link to `target` (node::link's form), or one no more with `target` empty: the object's
    // bytes stay as they are, the link is the header's fs part's.
    virtual void set_link(const who& w, const share& s, std::string key, std::string target, std::function<void(fs_err)> cb)
    {
        (void)w, (void)s, (void)key, (void)target;
        cb(fs_err::not_supported);
    }
    // A file's extended attributes (fs_xattr): its user metadata, user.<name> = x-amz-meta-<name>, within the store's
    // 8 KiB for all of them (fs_err::too_large past it). `value` empty in set_xattr removes the attribute.
    virtual void xattrs(const who& w, const share& s, std::string key,
                        std::function<void(fs_err, std::vector<std::pair<std::string, std::string>>)> cb)
    {
        (void)w, (void)s, (void)key;
        cb(fs_err::not_supported, {});
    }
    virtual void set_xattr(const who& w, const share& s, std::string key, std::string name, std::string value,
                           std::function<void(fs_err)> cb)
    {
        (void)w, (void)s, (void)key, (void)name, (void)value;
        cb(fs_err::not_supported);
    }
    // A file's named stream (an alternate data stream, a resource fork, a dead property too large for its header):
    // read whole, written whole (`remove` drops it), listed by name; kept by the file's id, so it moves with a rename.
    virtual void read_stream(const who& w, const share& s, std::string key, std::string name,
                             std::function<void(fs_err, std::string)> cb)
    {
        (void)w, (void)s, (void)key, (void)name;
        cb(fs_err::not_supported, {});
    }
    virtual void write_stream(const who& w, const share& s, std::string key, std::string name, std::string data,
                              bool remove, std::function<void(fs_err)> cb)
    {
        (void)w, (void)s, (void)key, (void)name, (void)data, (void)remove;
        cb(fs_err::not_supported);
    }
    virtual void stream_names(const who& w, const share& s, std::string key,
                              std::function<void(fs_err, std::vector<std::string>)> cb)
    {
        (void)w, (void)s, (void)key;
        cb(fs_err::not_supported, {});
    }
    // A folder's change value (fs_notify): larger after every change of anything below it, whichever protocol or shard
    // made it, and never smaller after a restart; what NFS's change attribute and a WebDAV folder's ETag are made of.
    // `folder` "" for the share's root (its prefix), else a key ending in '/'. 0 where the backing keeps none.
    virtual void folder_change(const who& w, const share& s, std::string folder, std::function<void(uint64_t)> cb)
    {
        (void)w, (void)s, (void)folder;
        cb(0);
    }
    // The key of the file with the id `fid` in the share (node::file_id), not_found when none is there or it lies
    // outside the share: what a protocol that names files by id (SMB FILE_OPEN_BY_FILE_ID, NFS handles) opens. With a
    // `gen` (node::generation; any_generation for none), not_found too for a file of another generation: one made
    // again under the id since the caller knew it, which its handle must not reach.
    virtual void key_of_id(const who& w, const share& s, uint64_t fid, uint32_t gen,
                           std::function<void(fs_err, std::string key)> cb)
    {
        (void)w, (void)s, (void)fid, (void)gen;
        cb(fs_err::not_supported, {});
    }
    // The key a name that is not there under `key` stands for when case is ignored (share::case_sensitive off): the
    // key whose NFC simple-case-folded form is `key`'s, an exact one first and then the first in order of those that
    // differ only in case; `key` itself when there is none. Called after a stat of `key` found nothing.
    virtual void resolve(const who& w, const share& s, std::string key, std::function<void(std::string key)> cb)
    {
        (void)w, (void)s;
        cb(std::move(key));
    }
    // A folder's names from `cursor` on (empty for the first page), at most `max`, in the store's order; `next` the
    // cursor of the page after, empty when there is none.
    virtual void list(const who& w, const share& s, std::string folder, std::string cursor, size_t max,
                      std::function<void(fs_err, std::vector<entry>, std::string next)> cb) = 0;
    virtual void read(const who& w, const share& s, std::string key, uint64_t off, uint32_t len,
                      std::function<void(fs_err, std::string)> cb) = 0;
    // The same into the `len` bytes at `dst`, which outlive the call: how many it read.
    virtual void read_into(const who& w, const share& s, std::string key, uint64_t off, uint32_t len, char* dst,
                           std::function<void(fs_err, uint32_t)> cb)
    {
        read(w, s, std::move(key), off, len, [dst, cb = std::move(cb)](fs_err e, std::string got)
        {
            std::memcpy(dst, got.data(), got.size());
            cb(e, static_cast<uint32_t>(got.size()));
        });
    }
    // The largest file the backing keeps, past which a write or a size is refused (fs_err::too_large).
    virtual uint64_t max_file_bytes() const { return ~uint64_t{0}; }
    // Whether an SMB client's CREATE of an empty file, delete-on-close and rename are answered before their syncs,
    // durable once its FLUSH is (SMB's own promise; a storage without --fsync always); and the sync such a FLUSH
    // waits for, made for all of them together.
    virtual bool names_until_flush() const { return false; }
    virtual void sync_names(std::function<void(fs_err)> cb) { cb(fs_err::ok); }
    // Whether a close that commits waits for one sync made for many (sync_names) instead of syncing its own file: a
    // backing whose commits are synced at all, the answer still waiting for the disk.
    virtual bool closes_share_syncs() const { return false; }
    // Calls `sink` with every change of a key of `s`'s bucket below `folder` ("" the bucket's root, else ending in '/'):
    // its children's, or with `tree` every key's below it, whichever shard or protocol made it, until the id it
    // returns is given to unwatch; 0 when nothing is watched, which a refusal is without `ready`. `ready` runs once a
    // change any shard makes reaches it.
    virtual uint64_t watch(const who& w, const share& s, std::string folder, bool tree,
                           std::function<void(const key_change&)> sink, std::function<void()> ready)
    {
        (void)w, (void)s, (void)folder, (void)tree, (void)sink;
        ready();
        return 0;
    }
    virtual void unwatch(uint64_t id) { (void)id; }
    // An open of `key` that does `ask.uses` and lets others do `ask.shares` (fs_handles.h), with the lease it asks
    // for: fs_err::sharing when another open of it refuses this one or this one refuses it, fs_err::breaking while
    // another client's lease is broken for it (asked again once a lease changes). Its bytes are pinned when it reads
    // a file that is there.
    virtual void open(const who& w, const share& s, std::string key, open_ask ask,
                      std::function<void(fs_err, std::shared_ptr<handle>, open_got)> cb) = 0;
    // The id of a file a CREATE makes at `key`, which its open answers with before anything is written and which the
    // file keeps once its staging commits it (8.2.1): a file made again under a name is another file. Its creation
    // time `created_ft` (FILETIME), which the open answered too, is the one committed.
    virtual uint64_t new_file_id(const share& s, const std::string& key, int64_t created_ft)
    {
        (void)created_ft;
        return default_file_id(s.bucket, key);
    }
    // A staging of `key`, empty or holding the object's bytes as they are now (`keep`); every open of the key gets
    // the same one while any has it, and one that is not `keep` empties it for all.
    virtual void stage(const who& w, const share& s, std::string key, bool keep,
                       std::function<void(fs_err, std::shared_ptr<staging>)> cb) = 0;
    virtual void make_folder(const who& w, const share& s, std::string key, std::function<void(fs_err)> cb) = 0;
    // A file's key, or a folder's and everything under it with `tree`, each removal of what is under it judged as its
    // own (one refused keeps the folder, not_empty); a folder with anything under it and no `tree` is not_empty, as
    // POSIX rmdir has it. WebDAV DELETE of a collection is recursive in storage_dav (dav_tree), not through this.
    virtual void remove(const who& w, const share& s, std::string key, bool tree, std::function<void(fs_err)> cb) = 0;
    // A file's or a folder's rename; a folder's is refused while a file under it is open (fs_err::access).
    virtual void move(const who& w, const share& s, std::string from, std::string to, bool replace,
                      std::function<void(fs_err)> cb) = 0;
    // The bytes a share holds at most and has free for `w`, 0 and 0 when it is not bounded.
    virtual void space(const who& w, const share& s, std::function<void(uint64_t total, uint64_t free)> cb) = 0;
    // `fn` called whenever any key's byte-range locks or leases change, while it lives, so a lock or an open that
    // waits is tried again.
    virtual void watch_locks(std::weak_ptr<std::function<void()>> fn) = 0;
};

}   // namespace socketley::fs
