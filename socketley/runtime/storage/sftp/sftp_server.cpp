#include "sftp_server.h"
#include "../../../shared/util/string_fill.h"

#include <openssl/evp.h>

#include <algorithm>
#include <cstdio>
#include <ctime>

#include "../../../shared/storage/fs_names.h"
#include "../../../shared/util/hex.h"
#include "../../../shared/util/wall_clock.h"

namespace socketley::storage::sftp
{

namespace
{

enum : uint8_t
{
    fxp_init = 1, fxp_version = 2, fxp_open = 3, fxp_close = 4, fxp_read = 5, fxp_write = 6, fxp_lstat = 7,
    fxp_fstat = 8, fxp_setstat = 9, fxp_fsetstat = 10, fxp_opendir = 11, fxp_readdir = 12, fxp_remove = 13,
    fxp_mkdir = 14, fxp_rmdir = 15, fxp_realpath = 16, fxp_stat = 17, fxp_rename = 18, fxp_readlink = 19,
    fxp_symlink = 20, fxp_status = 101, fxp_handle = 102, fxp_data = 103, fxp_name = 104, fxp_attrs = 105,
    fxp_extended = 200, fxp_extended_reply = 201
};

constexpr uint32_t fx_ok = 0, fx_eof = 1, fx_no_such_file = 2, fx_permission_denied = 3, fx_failure = 4,
                   fx_bad_message = 5, fx_op_unsupported = 8;
// The most bytes of hashes one check-file reply carries: well inside the 256 KiB packet OpenSSH takes.
constexpr uint64_t max_hashes_bytes = 192 * 1024;
constexpr uint32_t pf_read = 1, pf_write = 2, pf_append = 4, pf_creat = 8, pf_trunc = 0x10, pf_excl = 0x20;
constexpr uint32_t attr_size = 1, attr_uidgid = 2, attr_permissions = 4, attr_acmodtime = 8,
                   attr_extended = 0x80000000u;

const char* text_of(uint32_t code)
{
    switch (code)
    {
        case fx_ok:                return "Success";
        case fx_eof:               return "End of file";
        case fx_no_such_file:      return "No such file";
        case fx_permission_denied: return "Permission denied";
        case fx_bad_message:       return "Bad message";
        case fx_op_unsupported:    return "Operation unsupported";
        default:                   return "Failure";
    }
}

// What SETSTAT asks: the size and both times are kept (the modify time as the file's, x-amz-meta-mtime); permissions
// and owners are taken and not kept (the share's rights decide), as NFS's SETATTR takes them.
struct set_attrs
{
    bool has_size{false};
    uint64_t size{0};
    uint32_t atime{0}, mtime{0};
    bool has_times{false};
    bool has_perms{false};
    uint32_t perms{0};
    bool has_ids{false};
    uint32_t uid{0}, gid{0};
};

bool read_attrs(ssh::wire_reader& r, set_attrs& a)
{
    const uint32_t flags = r.u32();
    if (flags & attr_size)
    {
        a.has_size = true;
        a.size = r.u64();
    }
    if (flags & attr_uidgid)
    {
        a.has_ids = true;
        a.uid = r.u32();
        a.gid = r.u32();
    }
    if (flags & attr_permissions)
    {
        a.has_perms = true;
        a.perms = r.u32();
    }
    if (flags & attr_acmodtime)
    {
        a.has_times = true;
        a.atime = r.u32();
        a.mtime = r.u32();
    }
    if (flags & attr_extended)
        for (uint32_t n = r.u32(); n && r.ok(); --n)
        {
            r.string(4096);
            r.string(4096);
        }
    return r.ok();
}

std::string handle_text(uint32_t id)
{
    std::string s;
    bytes::append_be32(s, id);
    return s;
}

}   // namespace

session::session(fs::backing& store, fs::who who, uint32_t uid, uint32_t gid, ssh::channel_out& out,
                 std::function<void()> kick)
    : m_store(store), m_who(std::move(who)), m_uid(uid), m_gid(gid), m_out(out), m_kick(std::move(kick)),
      m_alive(std::make_shared<bool>(true))
{
}

session::~session()
{
    *m_alive = false;
    // Every open file's writes committed as its close would have, then the open let go.
    for (auto& [id, hs] : m_handles)
    {
        auto h = hs.h;
        const auto close = [h]()
        {
            if (h)
                h->closing([](bool, bool) {});
        };
        if (hs.st && hs.dirty)
            hs.st->commit([close](fs::fs_err) { close(); });
        else
            close();
    }
}

// ─── Packets ────────────────────────────────────────────────────────────────

void session::data(std::string_view bytes)
{
    // A channel the session ended takes nothing more: what a client sends after its bad length would be read from
    // the middle of a packet, and requests made of the bytes there carried out (fuzz_sftp: two SYMLINKs no client
    // sent made two files). connection_layer drops it after channel_out::exit; this is the belt, for a session fed
    // without the layer (fuzz_sftp).
    if (m_ended)
        return;
    m_in.append(bytes);
    size_t at = 0;
    while (m_in.size() - at >= 4)
    {
        const uint32_t len = bytes::load_be32(m_in.data() + at);
        if (len < 5 || len > max_packet + 1024)
        {
            // Nothing after a length that cannot be one is a packet: the channel ends, for this data and all after.
            m_in.clear();
            m_ended = true;
            m_out.exit(1);
            return;
        }
        if (m_in.size() - at - 4 < len)
            break;
        auto q = std::make_shared<request>();
        q->packet.assign(m_in, at + 4, len);
        at += 4 + len;
        q->type = static_cast<uint8_t>(q->packet[0]);
        q->r = ssh::wire_reader(std::string_view(q->packet).substr(1));
        q->id = q->r.u32();
        m_queue.push_back(std::move(q));
    }
    m_in.erase(0, at);
    m_in_data = true;
    next();
    m_in_data = false;
}

void session::eof()
{
    // The client is done sending; what it opened is closed once its requests are answered, by the destructor.
    if (m_queue.empty() && !m_running)
        m_out.exit(0);
}

void session::next()
{
    while (!m_running && !m_queue.empty() && m_out.pending() <= max_unsent)
    {
        req_ptr q = std::move(m_queue.front());
        m_queue.pop_front();
        m_running = true;
        run(q);
    }
}

void session::drained()
{
    // The client read: the requests held back behind its unread answers begin.
    if (m_in_data)
        return;
    m_in_data = true;
    next();
    m_in_data = false;
}

void session::finished()
{
    m_running = false;
    // An answer made on a later turn: the next request begins, and the connection sends what was answered.
    if (!m_in_data)
    {
        m_in_data = true;
        next();
        m_in_data = false;
        if (m_kick)
            m_kick();
    }
    if (!m_running && m_queue.empty())
        std::string().swap(m_spare);
}

void session::reply(std::string body)
{
    m_pkt.clear();
    bytes::append_be32(m_pkt, static_cast<uint32_t>(body.size()));
    m_pkt += body;
    m_out.send(m_pkt);
    if (m_pkt.capacity() > pkt_room_kept)
        std::string().swap(m_pkt);
    finished();
}

void session::reply_framed(std::string pkt)
{
    bytes::store_be32(pkt.data(), static_cast<uint32_t>(pkt.size() - 4));
    m_out.send(pkt);
    if (pkt.capacity() > m_spare.capacity())
        m_spare = std::move(pkt);
    finished();
}

void session::status(const req_ptr& q, uint32_t code, std::string_view msg)
{
    ssh::wire_writer w;
    w.byte(fxp_status);
    w.u32(q->id);
    w.u32(code);
    w.string(msg.empty() ? std::string_view(text_of(code)) : msg);
    w.string("");
    reply(w.take());
}

void session::status_of(const req_ptr& q, fs::fs_err e)
{
    switch (e)
    {
        case fs::fs_err::ok:            status(q, fx_ok); return;
        case fs::fs_err::not_found:     status(q, fx_no_such_file); return;
        case fs::fs_err::access:
        case fs::fs_err::read_only:     status(q, fx_permission_denied); return;
        case fs::fs_err::exists:        status(q, fx_failure, "File exists"); return;
        case fs::fs_err::not_empty:     status(q, fx_failure, "Directory not empty"); return;
        case fs::fs_err::is_dir:        status(q, fx_failure, "Is a directory"); return;
        case fs::fs_err::not_dir:       status(q, fx_failure, "Not a directory"); return;
        case fs::fs_err::sharing:
        case fs::fs_err::lock_conflict:
        case fs::fs_err::breaking:      status(q, fx_failure, "File in use"); return;
        case fs::fs_err::no_space:
        case fs::fs_err::quota:         status(q, fx_failure, "No space left"); return;
        case fs::fs_err::name_invalid:
        case fs::fs_err::too_long:      status(q, fx_failure, "Invalid name"); return;
        case fs::fs_err::too_large:     status(q, fx_failure, "File too large"); return;
        case fs::fs_err::cross_share:   status(q, fx_failure, "Not in the same share"); return;
        case fs::fs_err::not_supported: status(q, fx_op_unsupported); return;
        default:                        status(q, fx_failure); return;
    }
}

void session::name_one(const req_ptr& q, std::string_view name, std::string_view longname, const std::string& attrs)
{
    ssh::wire_writer w;
    w.byte(fxp_name);
    w.u32(q->id);
    w.u32(1);
    w.string(name);
    w.string(longname);
    w.raw(attrs);
    reply(w.take());
}

// ─── Paths and attributes ───────────────────────────────────────────────────

bool session::resolve(std::string_view path, target& t, bool folder)
{
    return resolve_path(m_store, m_who, path, t, folder);
}

std::string session::attrs_of(const fs::node& n, bool read_only) const
{
    ssh::wire_writer w;
    w.u32(attr_size | attr_uidgid | attr_permissions | attr_acmodtime);
    w.u64(n.directory ? 0 : n.size);
    w.u32(n.has_posix ? n.uid : m_uid);
    w.u32(n.has_posix ? n.gid : m_gid);
    const uint32_t perms = n.has_posix ? n.mode & 07777 : n.directory ? (read_only ? 0555u : 0755u)
                                                                      : (read_only ? 0444u : 0644u);
    const uint32_t mode = !n.link.empty() ? 0120777 : (n.directory ? 040000u : 0100000u) | perms;
    w.u32(mode);
    // The modify time a client set (x-amz-meta-mtime), else when the bytes were written.
    const int64_t m = n.mtime_ms / 1000;
    w.u32(static_cast<uint32_t>((n.times_set & fs::time_accessed) ? fs::seconds_of_filetime(n.accessed_ft) : m));
    w.u32(static_cast<uint32_t>(m));
    return w.take();
}

std::string session::dir_attrs(bool read_only) const
{
    fs::node n;
    n.err = fs::fs_err::ok;
    n.directory = true;
    return attrs_of(n, read_only);
}

std::string session::longname(std::string_view name, const fs::node& n, bool read_only) const
{
    // As `ls -l` writes a line, which some clients show and a few parse.
    const char* perms = !n.link.empty() ? "lrwxrwxrwx"
                        : n.directory   ? (read_only ? "dr-xr-xr-x" : "drwxr-xr-x")
                                        : (read_only ? "-r--r--r--" : "-rw-r--r--");
    const time_t t = static_cast<time_t>(n.mtime_ms / 1000);
    tm tmv{};
    gmtime_r(&t, &tmv);
    char when[32];
    const bool recent = t > static_cast<time_t>(wall::now_sec()) - 182 * 86400;
    std::strftime(when, sizeof when, recent ? "%b %e %H:%M" : "%b %e  %Y", &tmv);
    char head[160];
    std::snprintf(head, sizeof head, "%s    1 %-8.32s %-8.32s %8llu %s ", perms, m_who.user.c_str(),
                  m_who.user.c_str(), static_cast<unsigned long long>(n.directory ? 0 : n.size), when);
    return std::string(head) + std::string(name);
}

session::handle_state* session::handle_of(std::string_view h)
{
    if (h.size() != 4)
        return nullptr;
    const auto it = m_handles.find(bytes::load_be32(h.data()));
    return it == m_handles.end() ? nullptr : &it->second;
}

std::string session::new_handle(handle_state s)
{
    const uint32_t id = m_next_handle++;
    m_handles.emplace(id, std::move(s));
    return handle_text(id);
}

// ─── Requests ───────────────────────────────────────────────────────────────

void session::run(const req_ptr& q)
{
    if (q->type != fxp_init && !m_inited)
    {
        status(q, fx_bad_message, "INIT first");
        return;
    }
    switch (q->type)
    {
        case fxp_init:     do_init(q); return;
        case fxp_realpath: do_realpath(q, false); return;
        case fxp_stat:     do_stat(q, true); return;
        case fxp_lstat:    do_stat(q, false); return;
        case fxp_fstat:    do_fstat(q); return;
        case fxp_open:     do_open(q); return;
        case fxp_close:    do_close(q); return;
        case fxp_read:     do_read(q); return;
        case fxp_write:    do_write(q); return;
        case fxp_opendir:  do_opendir(q); return;
        case fxp_readdir:  do_readdir(q); return;
        case fxp_remove:   do_remove(q, false); return;
        case fxp_rmdir:    do_remove(q, true); return;
        case fxp_mkdir:    do_mkdir(q); return;
        case fxp_rename:   do_rename(q, false); return;
        case fxp_readlink: do_readlink(q); return;
        case fxp_symlink:  do_symlink(q); return;
        case fxp_setstat:  do_setstat(q, false); return;
        case fxp_fsetstat: do_setstat(q, true); return;
        case fxp_extended: do_extended(q); return;
        default:           status(q, fx_op_unsupported); return;
    }
}

void session::do_init(const req_ptr&)
{
    // The u32 after INIT is the client's version, not a request id; version 3 is answered whatever it says.
    m_inited = true;
    ssh::wire_writer w;
    w.byte(fxp_version);
    w.u32(3);
    for (const auto& [name, ver] : {std::pair<const char*, const char*>{"posix-rename@openssh.com", "1"},
                                    {"statvfs@openssh.com", "2"},
                                    {"fstatvfs@openssh.com", "2"},
                                    {"fsync@openssh.com", "1"},
                                    {"lsetstat@openssh.com", "1"},
                                    {"limits@openssh.com", "1"},
                                    {"expand-path@openssh.com", "1"},
                                    {"copy-data", "1"},
                                    {"check-file", "md5,sha1,sha256,sha512"},
                                    {"home-directory", "1"},
                                    {"users-groups-by-id@openssh.com", "1"}})
    {
        w.string(name);
        w.string(ver);
    }
    reply(w.take());
}

void session::do_realpath(const req_ptr& q, bool expand)
{
    std::string path(q->r.string(4096));
    if (!q->r.ok())
    {
        status(q, fx_bad_message);
        return;
    }
    // Home is `/`, where the shares are: "~" and "~/x" are expanded from it.
    if (expand && (path == "~" || path.starts_with("~/")))
        path = "/" + path.substr(1);
    const std::string p = normalize_path(path);
    // REALPATH's attributes are none (flags 0), as OpenSSH's are.
    name_one(q, p, p, std::string(4, '\0'));
}

void session::do_stat(const req_ptr& q, bool follow)
{
    const std::string path(q->r.string(4096));
    target t;
    if (!q->r.ok())
    {
        status(q, fx_bad_message);
        return;
    }
    if (!resolve(path, t))
    {
        status(q, fx_no_such_file);
        return;
    }
    if (t.root || t.share_root)
    {
        ssh::wire_writer w;
        w.byte(fxp_attrs);
        w.u32(q->id);
        w.raw(dir_attrs(t.root || t.share.read_only));
        reply(w.take());
        return;
    }
    auto alive = m_alive;
    const fs::share share = t.share;
    const std::string dir = t.path.substr(0, t.path.rfind('/') + 1);
    m_store.stat(m_who, share, t.key, [this, alive, q, share, follow, dir](fs::node n)
    {
        if (!*alive)
            return;
        if (n.err != fs::fs_err::ok)
        {
            status_of(q, n.err);
            return;
        }
        const auto give = [this, q, share](const fs::node& got)
        {
            ssh::wire_writer w;
            w.byte(fxp_attrs);
            w.u32(q->id);
            w.raw(attrs_of(got, share.read_only));
            reply(w.take());
        };
        // STAT follows a link to what it names (once, within the drive); LSTAT gives the link itself.
        if (!follow || n.link.size() <= 4)
        {
            give(n);
            return;
        }
        const std::string to = n.link.starts_with("abs:") ? n.link.substr(4) : dir + n.link.substr(4);
        target lt;
        if (!resolve(to, lt) || lt.root || lt.share_root)
        {
            fs::node d;
            d.err = fs::fs_err::ok;
            d.directory = true;
            give(d);
            return;
        }
        m_store.stat(m_who, lt.share, lt.key, [this, alive, q, give](fs::node ln)
        {
            if (!*alive)
                return;
            if (ln.err != fs::fs_err::ok)
                status_of(q, ln.err);
            else
                give(ln);
        });
    });
}

void session::do_fstat(const req_ptr& q)
{
    const std::string_view h = q->r.string(64);
    handle_state* hs = handle_of(h);
    if (!q->r.ok() || !hs)
    {
        status(q, hs ? fx_bad_message : fx_failure, hs ? std::string_view{} : "Invalid handle");
        return;
    }
    if (hs->dir)
    {
        ssh::wire_writer w;
        w.byte(fxp_attrs);
        w.u32(q->id);
        w.raw(dir_attrs(hs->root || hs->share.read_only));
        reply(w.take());
        return;
    }
    auto alive = m_alive;
    const auto st = hs->st;
    const bool ro = hs->share.read_only;
    m_store.stat(m_who, hs->share, hs->key, [this, alive, q, st, ro](fs::node n)
    {
        if (!*alive)
            return;
        // A file this client writes is the size its writes made it, committed or not.
        if (st)
        {
            n.err = fs::fs_err::ok;
            n.size = st->size();
        }
        if (n.err != fs::fs_err::ok)
        {
            status_of(q, n.err);
            return;
        }
        ssh::wire_writer w;
        w.byte(fxp_attrs);
        w.u32(q->id);
        w.raw(attrs_of(n, ro));
        reply(w.take());
    });
}

void session::do_open(const req_ptr& q)
{
    ssh::wire_reader& r = q->r;
    const std::string path(r.string(4096));
    const uint32_t pflags = r.u32();
    set_attrs ignored;
    if (!read_attrs(r, ignored))
    {
        status(q, fx_bad_message);
        return;
    }
    target t;
    if (!resolve(path, t))
    {
        status(q, fx_no_such_file);
        return;
    }
    if (t.root || t.share_root)
    {
        status(q, fx_failure, "Is a directory");
        return;
    }
    const bool writable = pflags & (pf_write | pf_append | pf_creat | pf_trunc);
    const bool readable = (pflags & pf_read) || !writable;
    if (writable && t.share.read_only)
    {
        status(q, fx_permission_denied);
        return;
    }
    if (m_handles.size() >= max_handles)
    {
        status(q, fx_failure, "Too many open files");
        return;
    }
    auto alive = m_alive;
    // Held once by the steps below, not copied into each of their closures with its share.
    const auto tp = std::make_shared<const target>(std::move(t));
    m_store.stat(m_who, tp->share, tp->key, [this, alive, q, tp, pflags, writable, readable](fs::node n)
    {
        if (!*alive)
            return;
        const bool exists = n.err == fs::fs_err::ok;
        if (exists && n.directory)
        {
            status(q, fx_failure, "Is a directory");
            return;
        }
        if (!exists && n.err != fs::fs_err::not_found)
        {
            status_of(q, n.err);
            return;
        }
        if (!exists && !(pflags & pf_creat))
        {
            status(q, fx_no_such_file);
            return;
        }
        if (exists && (pflags & pf_creat) && (pflags & pf_excl))
        {
            status(q, fx_failure, "File exists");
            return;
        }
        const bool fresh = !exists || (pflags & pf_trunc);
        const auto open_it = [this, alive, q, tp, writable, readable, exists, pflags](std::shared_ptr<fs::staging> st)
        {
            fs::open_ask ask;
            ask.uses = (readable ? fs::use_read : 0) | (writable ? fs::use_write : 0);
            ask.shares = fs::use_all;
            ask.may_wait = false;
            ask.overwrite = st && exists;
            m_store.open(m_who, tp->share, tp->key, ask,
                         [this, alive, q, tp, writable, readable, exists, pflags, st](
                             fs::fs_err e, std::shared_ptr<fs::handle> h, fs::open_got)
            {
                if (!*alive)
                    return;
                if (e != fs::fs_err::ok)
                {
                    status_of(q, e);
                    return;
                }
                handle_state s;
                s.share = tp->share;
                s.key = tp->key;
                s.path = tp->path;
                s.h = std::move(h);
                s.st = st;
                s.readable = readable;
                s.writable = writable;
                s.append = pflags & pf_append;
                // An existing file emptied by TRUNC is committed at its close, and so is one made, whose commit at
                // its open synced nothing.
                s.dirty = st != nullptr;
                ssh::wire_writer w;
                w.byte(fxp_handle);
                w.u32(q->id);
                w.string(new_handle(std::move(s)));
                reply(w.take());
            });
        };
        if (!fresh || !writable)
        {
            open_it(nullptr);
            return;
        }
        // Made empty (or emptied); a new file is shown at once (show_open: the drives' stat and listings see it as it
        // grows, S3 once its close commits it), so it is there before its first write, as sftp-server makes it.
        m_store.stage(m_who, tp->share, tp->key, false, [this, alive, q, exists, open_it](fs::fs_err e,
                                                                                    std::shared_ptr<fs::staging> st)
        {
            if (!*alive)
                return;
            if (e != fs::fs_err::ok || !st)
            {
                status_of(q, e != fs::fs_err::ok ? e : fs::fs_err::io);
                return;
            }
            if (exists)
            {
                open_it(st);
                return;
            }
            st->show_open([this, alive, q, st, open_it](fs::fs_err ce)
            {
                if (!*alive)
                    return;
                if (ce != fs::fs_err::ok)
                    status_of(q, ce);
                else
                    open_it(st);
            });
        });
    });
}

void session::do_close(const req_ptr& q)
{
    const std::string_view h = q->r.string(64);
    handle_state* hs = handle_of(h);
    if (!q->r.ok() || !hs)
    {
        status(q, fx_failure, "Invalid handle");
        return;
    }
    const uint32_t hid = bytes::load_be32(h.data());
    handle_state s = std::move(*hs);
    m_handles.erase(hid);
    auto alive = m_alive;
    auto fh = s.h;
    const auto closed = [this, alive, q, fh](fs::fs_err e)
    {
        if (fh)
            fh->closing([](bool, bool) {});
        if (*alive)
            status_of(q, e);
    };
    if (s.st && s.dirty && m_store.closes_share_syncs())
    {
        // Committed without its own syncs, then answered once a sync begun after it is done, which every close then
        // under way waits for too (persist::group_sync): on the disk before the answer, as --fsync always has it, and
        // one syncfs for many small files where each had its file's and its folder's fsync.
        s.st->commit_visible([this, alive, closed](fs::fs_err e)
        {
            if (!*alive)
                return;
            if (e != fs::fs_err::ok)
            {
                closed(e);
                return;
            }
            m_store.sync_names(closed);
        });
    }
    else if (s.st && s.dirty)
        s.st->commit(closed);
    else
        closed(fs::fs_err::ok);
}

void session::do_read(const req_ptr& q)
{
    const std::string_view h = q->r.string(64);
    const uint64_t off = q->r.u64();
    const uint32_t len = std::min<uint32_t>(q->r.u32(), max_io);
    handle_state* hs = handle_of(h);
    if (!q->r.ok() || !hs || hs->dir)
    {
        status(q, fx_failure, "Invalid handle");
        return;
    }
    if (!hs->readable)
    {
        status(q, fx_permission_denied);
        return;
    }
    // The reply is made around the bytes: room for its length, its header, then the data read straight into place, in
    // the last READ's buffer where there is one. The data's room is left as it is: a short read shrinks it.
    auto buf = std::make_shared<std::string>(std::move(m_spare));
    m_spare.clear();
    constexpr size_t at = 4 + 1 + 4 + 4;
    socketley::string_room(*buf, at + len);
    (*buf)[4] = static_cast<char>(fxp_data);
    bytes::store_be32(buf->data() + 5, q->id);
    auto alive = m_alive;
    const auto got = [this, alive, q, buf, at](fs::fs_err e, uint32_t n)
    {
        if (!*alive)
            return;
        if (e != fs::fs_err::ok)
        {
            status_of(q, e);
            return;
        }
        if (n == 0)
        {
            status(q, fx_eof);
            return;
        }
        buf->resize(at + n);
        bytes::store_be32(buf->data() + at - 4, n);
        reply_framed(std::move(*buf));
    };
    if (len == 0)
    {
        got(fs::fs_err::ok, 0);
        return;
    }
    if (hs->st)
        hs->st->read_into(off, len, buf->data() + at, got);
    else if (hs->h)
        hs->h->read_into(off, len, buf->data() + at, got);
    else
        m_store.read_into(m_who, hs->share, hs->key, off, len, buf->data() + at, got);
}

void session::with_staging(uint32_t hid, std::function<void(fs::fs_err, std::shared_ptr<fs::staging>)> cb)
{
    const auto it = m_handles.find(hid);
    if (it == m_handles.end())
    {
        cb(fs::fs_err::stale, nullptr);
        return;
    }
    if (it->second.st)
    {
        cb(fs::fs_err::ok, it->second.st);
        return;
    }
    auto alive = m_alive;
    m_store.stage(m_who, it->second.share, it->second.key, true,
                  [this, alive, hid, cb](fs::fs_err e, std::shared_ptr<fs::staging> st)
    {
        if (!*alive)
            return;
        const auto again = m_handles.find(hid);
        if (e != fs::fs_err::ok || !st || again == m_handles.end())
        {
            cb(e != fs::fs_err::ok ? e : fs::fs_err::stale, nullptr);
            return;
        }
        if (!again->second.st)
            again->second.st = std::move(st);
        cb(fs::fs_err::ok, again->second.st);
    });
}

void session::do_write(const req_ptr& q)
{
    const std::string_view h = q->r.string(64);
    const uint64_t off = q->r.u64();
    const std::string_view data = q->r.string(max_packet);
    handle_state* hs = handle_of(h);
    if (!q->r.ok() || !hs || hs->dir)
    {
        status(q, fx_failure, "Invalid handle");
        return;
    }
    if (!hs->writable)
    {
        status(q, fx_permission_denied);
        return;
    }
    const uint32_t hid = bytes::load_be32(h.data());
    auto alive = m_alive;
    with_staging(hid, [this, alive, q, hid, off, data](fs::fs_err e, std::shared_ptr<fs::staging> st)
    {
        if (!*alive)
            return;
        if (e != fs::fs_err::ok)
        {
            status_of(q, e);
            return;
        }
        const auto it = m_handles.find(hid);
        if (it == m_handles.end())
        {
            status(q, fx_failure, "Invalid handle");
            return;
        }
        it->second.dirty = true;
        if (it->second.h)
            it->second.h->written();
        const uint64_t at = it->second.append ? st->size() : off;
        // The bytes are the request packet's, which the request keeps until it is answered.
        st->write_kept(at, data, q, [this, alive, q](fs::fs_err we)
        {
            if (*alive)
                status_of(q, we);
        });
    });
}

void session::do_opendir(const req_ptr& q)
{
    const std::string path(q->r.string(4096));
    target t;
    if (!q->r.ok())
    {
        status(q, fx_bad_message);
        return;
    }
    if (!resolve(path, t))
    {
        status(q, fx_no_such_file);
        return;
    }
    if (m_handles.size() >= max_handles)
    {
        status(q, fx_failure, "Too many open files");
        return;
    }
    handle_state s;
    s.dir = true;
    s.root = t.root;
    s.share = t.share;
    s.path = t.path;
    if (t.root || t.share_root)
    {
        s.key = t.key;
        ssh::wire_writer w;
        w.byte(fxp_handle);
        w.u32(q->id);
        w.string(new_handle(std::move(s)));
        reply(w.take());
        return;
    }
    auto alive = m_alive;
    m_store.stat(m_who, t.share, t.key, [this, alive, q, s, t](fs::node n) mutable
    {
        if (!*alive)
            return;
        if (n.err != fs::fs_err::ok)
        {
            status_of(q, n.err);
            return;
        }
        if (!n.directory)
        {
            status(q, fx_failure, "Not a directory");
            return;
        }
        s.key = t.key + "/";
        ssh::wire_writer w;
        w.byte(fxp_handle);
        w.u32(q->id);
        w.string(new_handle(std::move(s)));
        reply(w.take());
    });
}

void session::do_readdir(const req_ptr& q)
{
    const std::string_view h = q->r.string(64);
    handle_state* hs = handle_of(h);
    if (!q->r.ok() || !hs || !hs->dir)
    {
        status(q, fx_failure, "Invalid handle");
        return;
    }
    const uint32_t hid = bytes::load_be32(h.data());
    // What a page holds, given back up to a hundred names at a time.
    const auto emit = [this, q, hid]()
    {
        const auto it = m_handles.find(hid);
        if (it == m_handles.end())
        {
            status(q, fx_failure, "Invalid handle");
            return;
        }
        handle_state& d = it->second;
        ssh::wire_writer body;
        uint32_t n = 0;
        // A share listed at `/` is shown writable; what it lets be done is its own.
        const bool ro = !d.root && d.share.read_only;
        for (; d.pos < d.entries.size() && n < 100; ++d.pos)
        {
            const fs::entry& e = d.entries[d.pos];
            if (e.name.empty())
                continue;
            body.string(e.name);
            body.string(longname(e.name, e.n, ro));
            body.raw(attrs_of(e.n, ro));
            ++n;
        }
        if (n == 0)
        {
            status(q, fx_eof);
            return;
        }
        ssh::wire_writer w;
        w.byte(fxp_name);
        w.u32(q->id);
        w.u32(n);
        w.raw(body.out());
        reply(w.take());
    };
    if (hs->pos < hs->entries.size())
    {
        emit();
        return;
    }
    if (hs->listed)
    {
        status(q, fx_eof);
        return;
    }
    if (hs->root)
    {
        // `/` holds the shares this user sees.
        hs->entries.clear();
        for (const fs::share& s : m_store.shares(m_who))
        {
            fs::entry e;
            e.name = s.name;
            e.n.err = fs::fs_err::ok;
            e.n.directory = true;
            hs->entries.push_back(std::move(e));
        }
        hs->pos = 0;
        hs->listed = true;
        emit();
        return;
    }
    auto alive = m_alive;
    m_store.list(m_who, hs->share, hs->key, hs->cursor, 500,
                 [this, alive, q, hid, emit](fs::fs_err e, std::vector<fs::entry> page, std::string next_cursor)
    {
        if (!*alive)
            return;
        const auto it = m_handles.find(hid);
        if (it == m_handles.end())
        {
            status(q, fx_failure, "Invalid handle");
            return;
        }
        if (e != fs::fs_err::ok)
        {
            status_of(q, e);
            return;
        }
        it->second.entries = std::move(page);
        it->second.pos = 0;
        it->second.cursor = std::move(next_cursor);
        it->second.listed = it->second.cursor.empty();
        emit();
    });
}

void session::do_remove(const req_ptr& q, bool dir)
{
    const std::string path(q->r.string(4096));
    target t;
    if (!q->r.ok())
    {
        status(q, fx_bad_message);
        return;
    }
    if (!resolve(path, t))
    {
        status(q, fx_no_such_file);
        return;
    }
    if (t.root || t.share_root || t.share.read_only)
    {
        status(q, fx_permission_denied);
        return;
    }
    auto alive = m_alive;
    m_store.stat(m_who, t.share, t.key, [this, alive, q, t, dir](fs::node n)
    {
        if (!*alive)
            return;
        if (n.err != fs::fs_err::ok)
        {
            status_of(q, n.err);
            return;
        }
        if (n.directory != dir)
        {
            status(q, fx_failure, dir ? "Not a directory" : "Is a directory");
            return;
        }
        m_store.remove(m_who, t.share, dir ? t.key + "/" : t.key, false, [this, alive, q](fs::fs_err e)
        {
            if (*alive)
                status_of(q, e);
        });
    });
}

void session::do_mkdir(const req_ptr& q)
{
    const std::string path(q->r.string(4096));
    set_attrs ignored;
    target t;
    if (!read_attrs(q->r, ignored))
    {
        status(q, fx_bad_message);
        return;
    }
    if (!resolve(path, t, true))
    {
        status(q, fx_no_such_file);
        return;
    }
    if (t.root || t.share_root || t.share.read_only)
    {
        status(q, t.root || t.share_root ? fx_failure : fx_permission_denied);
        return;
    }
    auto alive = m_alive;
    m_store.make_folder(m_who, t.share, t.key, [this, alive, q](fs::fs_err e)
    {
        if (*alive)
            status_of(q, e);
    });
}

void session::do_rename(const req_ptr& q, bool replace)
{
    const std::string from(q->r.string(4096));
    const std::string to(q->r.string(4096));
    target a, b;
    if (!q->r.ok())
    {
        status(q, fx_bad_message);
        return;
    }
    if (!resolve(from, a))
    {
        status(q, fx_no_such_file);
        return;
    }
    if (!resolve(to, b) || a.root || a.share_root || b.root || b.share_root)
    {
        status(q, fx_failure);
        return;
    }
    if (a.share.name != b.share.name)
    {
        status_of(q, fs::fs_err::cross_share);
        return;
    }
    if (a.share.read_only)
    {
        status(q, fx_permission_denied);
        return;
    }
    auto alive = m_alive;
    m_store.stat(m_who, a.share, a.key, [this, alive, q, a, b, replace](fs::node n)
    {
        if (!*alive)
            return;
        if (n.err != fs::fs_err::ok)
        {
            status_of(q, n.err);
            return;
        }
        const std::string src = n.directory ? a.key + "/" : a.key, dst = n.directory ? b.key + "/" : b.key;
        // SFTP v3's RENAME does not replace what is there; posix-rename does.
        m_store.move(m_who, a.share, src, dst, replace, [this, alive, q](fs::fs_err e)
        {
            if (*alive)
                status_of(q, e);
        });
    });
}

void session::do_readlink(const req_ptr& q)
{
    const std::string path(q->r.string(4096));
    target t;
    if (!q->r.ok() || !resolve(path, t) || t.root || t.share_root)
    {
        status(q, q->r.ok() ? fx_no_such_file : fx_bad_message);
        return;
    }
    auto alive = m_alive;
    m_store.stat(m_who, t.share, t.key, [this, alive, q](fs::node n)
    {
        if (!*alive)
            return;
        if (n.err != fs::fs_err::ok)
        {
            status_of(q, n.err);
            return;
        }
        if (n.link.size() <= 4)
        {
            status(q, fx_failure, "Not a symbolic link");
            return;
        }
        const std::string to = n.link.substr(4);
        name_one(q, to, to, std::string(4, '\0'));
    });
}

void session::do_symlink(const req_ptr& q)
{
    // OpenSSH's order, which its clients send: the target first, then the link's own path.
    const std::string to(q->r.string(4096));
    const std::string path(q->r.string(4096));
    target t;
    if (!q->r.ok() || to.empty())
    {
        status(q, fx_bad_message);
        return;
    }
    if (!resolve(path, t) || t.root || t.share_root)
    {
        status(q, fx_failure);
        return;
    }
    if (t.share.read_only)
    {
        status(q, fx_permission_denied);
        return;
    }
    auto alive = m_alive;
    m_store.stat(m_who, t.share, t.key, [this, alive, q, t, to](fs::node n)
    {
        if (!*alive)
            return;
        if (n.err == fs::fs_err::ok)
        {
            status(q, fx_failure, "File exists");
            return;
        }
        m_store.stage(m_who, t.share, t.key, false, [this, alive, q, t, to](fs::fs_err e, std::shared_ptr<fs::staging> st)
        {
            if (!*alive)
                return;
            if (e != fs::fs_err::ok || !st)
            {
                status_of(q, e != fs::fs_err::ok ? e : fs::fs_err::io);
                return;
            }
            st->commit([this, alive, q, t, to, st](fs::fs_err ce)
            {
                if (!*alive)
                    return;
                if (ce != fs::fs_err::ok)
                {
                    status_of(q, ce);
                    return;
                }
                m_store.set_link(m_who, t.share, t.key, (to.starts_with("/") ? "abs:" : "rel:") + to,
                                 [this, alive, q](fs::fs_err le)
                {
                    if (*alive)
                        status_of(q, le);
                });
            });
        });
    });
}

void session::set_size(const target& t, uint32_t hid, uint64_t size, std::function<void(fs::fs_err)> cb)
{
    auto alive = m_alive;
    if (hid)
    {
        with_staging(hid, [this, alive, hid, size, cb](fs::fs_err e, std::shared_ptr<fs::staging> st)
        {
            if (!*alive)
                return;
            if (e != fs::fs_err::ok)
            {
                cb(e);
                return;
            }
            if (const auto it = m_handles.find(hid); it != m_handles.end())
            {
                it->second.dirty = true;
                if (it->second.h)
                    it->second.h->written();
            }
            st->truncate(size, cb);
        });
        return;
    }
    // A path with no file is answered so, as truncate(2) answers it (OpenSSH's sftp-server): a staging of a key that
    // is not there is a new, empty file, which the commit made (fuzz_sftp: a SETSTAT of a size made a file).
    m_store.stat(m_who, t.share, t.key, [this, alive, t, size, cb](fs::node n)
    {
        if (!*alive)
            return;
        if (n.err != fs::fs_err::ok || n.directory)
        {
            cb(n.err != fs::fs_err::ok ? n.err : fs::fs_err::is_dir);
            return;
        }
        m_store.stage(m_who, t.share, t.key, size != 0, [alive, size, cb](fs::fs_err e, std::shared_ptr<fs::staging> st)
        {
            if (!*alive)
                return;
            if (e != fs::fs_err::ok || !st)
            {
                cb(e != fs::fs_err::ok ? e : fs::fs_err::io);
                return;
            }
            st->truncate(size, [alive, st, cb](fs::fs_err te)
            {
                if (!*alive)
                    return;
                if (te != fs::fs_err::ok)
                    cb(te);
                else
                    st->commit(cb);
            });
        });
    });
}

void session::do_setstat(const req_ptr& q, bool by_handle)
{
    target t;
    uint32_t hid = 0;
    if (by_handle)
    {
        const std::string_view h = q->r.string(64);
        handle_state* hs = handle_of(h);
        if (!hs || hs->dir)
        {
            status(q, fx_failure, "Invalid handle");
            return;
        }
        hid = bytes::load_be32(h.data());
        t.share = hs->share;
        t.key = hs->key;
    }
    else
    {
        const std::string path(q->r.string(4096));
        if (!q->r.ok() || !resolve(path, t))
        {
            status(q, q->r.ok() ? fx_no_such_file : fx_bad_message);
            return;
        }
    }
    set_attrs a;
    if (!read_attrs(q->r, a))
    {
        status(q, fx_bad_message);
        return;
    }
    if (t.root || t.share_root)
    {
        status(q, fx_ok);
        return;
    }
    if ((a.has_size || a.has_times || a.has_perms || a.has_ids) && t.share.read_only)
    {
        status(q, fx_permission_denied);
        return;
    }
    auto alive = m_alive;
    // A folder has no object its times or mode are kept in: they are taken and not kept, as the share's own are
    // (rclone sets a folder's modify time after it copied into it, and fails the copy on a refusal).
    const auto refused = [this, alive, q, t](fs::fs_err e)
    {
        if (e != fs::fs_err::not_found)
        {
            status_of(q, e);
            return;
        }
        m_store.stat(m_who, t.share, t.key, [this, alive, q](fs::node n)
        {
            if (*alive)
                status_of(q, n.err == fs::fs_err::ok && n.directory ? fs::fs_err::ok : fs::fs_err::not_found);
        });
    };
    // Last the mode and owners, kept in the fs part (`chmod`, `chown`, `rsync -a`).
    const auto finish = [this, alive, q, t, a, refused]()
    {
        if (!a.has_perms && !a.has_ids)
        {
            status(q, fx_ok);
            return;
        }
        m_store.set_posix(m_who, t.share, t.key, a.has_perms, a.perms, a.has_ids, a.uid, a.gid,
                          [this, alive, q, refused](fs::fs_err e)
        {
            if (!*alive)
                return;
            if (e == fs::fs_err::ok || e == fs::fs_err::not_supported)
                status(q, fx_ok);
            else
                refused(e);
        });
    };
    const auto times = [this, alive, q, t, a, finish, refused]()
    {
        if (!a.has_times || (!a.atime && !a.mtime))
        {
            finish();
            return;
        }
        // The access time kept, and the modify time as the file's from now on (scp -p, rsync -t over sshfs, sftp's put
        // -p, WinSCP): the object's x-amz-meta-mtime, which every protocol and S3 show.
        const auto written = [this, alive, q, t, a, finish, refused]()
        {
            if (!a.mtime)
            {
                finish();
                return;
            }
            m_store.set_written(m_who, t.share, t.key, fs::filetime_of_seconds(a.mtime), 0,
                                [this, alive, q, finish, refused](fs::fs_err e)
            {
                if (!*alive)
                    return;
                if (e != fs::fs_err::ok && e != fs::fs_err::not_supported)
                    refused(e);
                else
                    finish();
            });
        };
        if (!a.atime)
        {
            written();
            return;
        }
        // Both, as rclone and sftp's put -p set them: one change of the header.
        if (a.mtime)
        {
            fs::time_set both;
            both.with(fs::time_accessed, fs::filetime_of_seconds(a.atime))
                .with(fs::time_written, fs::filetime_of_seconds(a.mtime));
            m_store.set_times(m_who, t.share, t.key, both, [this, alive, q, finish, refused](fs::fs_err e)
            {
                if (!*alive)
                    return;
                if (e != fs::fs_err::ok && e != fs::fs_err::not_supported)
                    refused(e);
                else
                    finish();
            });
            return;
        }
        fs::time_set at;
        at.with(fs::time_accessed, fs::filetime_of_seconds(a.atime));
        m_store.set_basics(m_who, t.share, t.key, at, false, 0, [this, alive, q, written, refused](fs::fs_err e)
        {
            if (!*alive)
                return;
            if (e != fs::fs_err::ok && e != fs::fs_err::not_supported)
                refused(e);
            else
                written();
        });
    };
    if (!a.has_size)
    {
        times();
        return;
    }
    set_size(t, hid, a.size, [this, alive, q, times](fs::fs_err e)
    {
        if (!*alive)
            return;
        if (e != fs::fs_err::ok)
            status_of(q, e);
        else
            times();
    });
}

void session::do_extended(const req_ptr& q)
{
    const std::string_view name = q->r.string(128);
    if (!q->r.ok())
    {
        status(q, fx_bad_message);
        return;
    }
    if (name == "posix-rename@openssh.com")
        do_rename(q, true);
    else if (name == "statvfs@openssh.com")
        do_statvfs(q, false);
    else if (name == "fstatvfs@openssh.com")
        do_statvfs(q, true);
    else if (name == "fsync@openssh.com")
        do_fsync(q);
    else if (name == "lsetstat@openssh.com")
        do_setstat(q, false);
    else if (name == "expand-path@openssh.com")
        do_realpath(q, true);
    else if (name == "copy-data")
        do_copy_data(q);
    else if (name == "check-file-handle" || name == "check-file-name")
        do_check_file(q, name == "check-file-handle");
    else if (name == "limits@openssh.com")
    {
        ssh::wire_writer w;
        w.byte(fxp_extended_reply);
        w.u32(q->id);
        w.u64(max_packet);
        w.u64(max_io);
        w.u64(max_io);
        w.u64(max_handles);
        reply(w.take());
    }
    else if (name == "home-directory")
        name_one(q, "/", "/", std::string(4, '\0'));
    else if (name == "users-groups-by-id@openssh.com")
    {
        // Each id asked named if it is this user's, empty otherwise.
        const std::string_view uids = q->r.string(4096), gids = q->r.string(4096);
        if (!q->r.ok() || uids.size() % 4 || gids.size() % 4)
        {
            status(q, fx_bad_message);
            return;
        }
        ssh::wire_writer users, groups;
        for (size_t i = 0; i < uids.size(); i += 4)
            users.string(bytes::load_be32(uids.data() + i) == m_uid ? std::string_view(m_who.user) : std::string_view{});
        for (size_t i = 0; i < gids.size(); i += 4)
            groups.string(bytes::load_be32(gids.data() + i) == m_gid ? std::string_view(m_who.user) : std::string_view{});
        ssh::wire_writer w;
        w.byte(fxp_extended_reply);
        w.u32(q->id);
        w.string(users.out());
        w.string(groups.out());
        reply(w.take());
    }
    else
        status(q, fx_op_unsupported);
}

void session::do_statvfs(const req_ptr& q, bool by_handle)
{
    fs::share share;
    bool have = false;
    if (by_handle)
    {
        handle_state* hs = handle_of(q->r.string(64));
        if (hs && !hs->root)
        {
            share = hs->share;
            have = true;
        }
    }
    else
    {
        target t;
        if (resolve(q->r.string(4096), t) && !t.root)
        {
            share = t.share;
            have = true;
        }
    }
    auto alive = m_alive;
    const auto answer = [this, alive, q, ro = have && share.read_only](uint64_t total, uint64_t free)
    {
        if (!*alive)
            return;
        // An unbounded share is shown as a TiB with all of it free.
        if (total == 0)
            total = free = 1ull << 40;
        const uint64_t bs = 4096;
        ssh::wire_writer w;
        w.byte(fxp_extended_reply);
        w.u32(q->id);
        w.u64(bs);
        w.u64(bs);
        w.u64(total / bs);
        w.u64(free / bs);
        w.u64(free / bs);
        w.u64(1ull << 32);
        w.u64(1ull << 32);
        w.u64(1ull << 32);
        w.u64(0);
        w.u64((ro ? 1 : 0) | 2);   // ST_RDONLY, ST_NOSUID
        w.u64(255);
        reply(w.take());
    };
    if (!have)
    {
        answer(0, 0);
        return;
    }
    m_store.space(m_who, share, answer);
}

void session::do_fsync(const req_ptr& q)
{
    handle_state* hs = handle_of(q->r.string(64));
    if (!hs || hs->dir)
    {
        status(q, fx_failure, "Invalid handle");
        return;
    }
    if (!hs->st || !hs->dirty)
    {
        status(q, fx_ok);
        return;
    }
    hs->dirty = false;
    auto alive = m_alive;
    hs->st->commit([this, alive, q](fs::fs_err e)
    {
        if (*alive)
            status_of(q, e);
    });
}

void session::do_check_file(const req_ptr& q, bool by_handle)
{
    ssh::wire_reader& r = q->r;
    const std::string what(r.string(4096));
    const std::string algos(r.string(256));
    const uint64_t start = r.u64();
    const uint64_t length = r.u64();
    const uint32_t block = r.u32();
    if (!r.ok())
    {
        status(q, fx_bad_message);
        return;
    }
    // The first of the client's algorithms that is had.
    std::string algo;
    for (size_t at = 0; at <= algos.size() && algo.empty();)
    {
        const size_t comma = std::min(algos.find(',', at), algos.size());
        const std::string a = algos.substr(at, comma - at);
        if (a == "md5" || a == "sha1" || a == "sha256" || a == "sha512")
            algo = a;
        at = comma + 1;
    }
    if (algo.empty())
    {
        status(q, fx_op_unsupported, "No hash of those");
        return;
    }
    // A block is the whole range (0) or 256 bytes at least (draft-ietf-secsh-filexfer-extensions 3): smaller ones would
    // ask a hash of every few bytes.
    if (block != 0 && block < 256)
    {
        status(q, fx_failure, "A block is 256 bytes at least");
        return;
    }
    fs::share share;
    std::string key;
    if (by_handle)
    {
        handle_state* hs = handle_of(what);
        if (!hs || hs->dir || hs->root || !hs->readable)
        {
            status(q, fx_failure, "Invalid handle");
            return;
        }
        share = hs->share;
        key = hs->key;
    }
    else
    {
        target t;
        if (!resolve(what, t) || t.root || t.share_root)
        {
            status(q, fx_no_such_file);
            return;
        }
        share = t.share;
        key = t.key;
    }
    auto alive = m_alive;
    m_store.stat(m_who, share, key, [this, alive, q, share, key, algo, start, length, block](fs::node n)
    {
        if (!*alive)
            return;
        if (n.err != fs::fs_err::ok || n.directory)
        {
            status_of(q, n.err != fs::fs_err::ok ? n.err : fs::fs_err::is_dir);
            return;
        }
        const uint64_t end = length == 0 ? n.size : std::min<uint64_t>(n.size, start + length);
        // The hashes go in one reply, which has to fit a packet.
        const uint64_t md_len = algo == "md5" ? 16 : algo == "sha1" ? 20 : algo == "sha256" ? 32 : 64;
        const uint64_t blocks = block && end > start ? (end - start + block - 1) / block : 1;
        if (blocks * md_len > max_hashes_bytes)
        {
            status(q, fx_failure, "That many hashes do not fit one reply; ask for larger blocks");
            return;
        }
        const auto answer = [this, q, algo](const std::string& hashes)
        {
            ssh::wire_writer w;
            w.byte(fxp_extended_reply);
            w.u32(q->id);
            w.string("check-file");
            w.string(algo);
            w.raw(hashes);
            reply(w.take());
        };
        // The whole file's MD5 as its ETag says it, where it is one (an object written in one part).
        std::string tag = n.etag;
        if (tag.size() >= 2 && tag.front() == '"')
            tag = tag.substr(1, tag.size() - 2);
        std::string md5;
        if (algo == "md5" && start == 0 && end == n.size && block == 0 && tag.size() == 32 && hex_decode(tag, md5))
        {
            answer(md5);
            return;
        }
        // Else read and hashed, a block (or the whole range) at a time.
        const EVP_MD* md = algo == "md5" ? EVP_md5() : algo == "sha1" ? EVP_sha1() : algo == "sha256" ? EVP_sha256() : EVP_sha512();
        struct job
        {
            uint64_t at, end, block_end;
            uint32_t block;
            EVP_MD_CTX* ctx{nullptr};
            std::string out;
            std::string buf;
            ~job() { EVP_MD_CTX_free(ctx); }
        };
        auto j = std::make_shared<job>();
        j->at = start;
        j->end = end;
        j->block = block;
        j->block_end = block ? std::min<uint64_t>(end, start + block) : end;
        j->ctx = EVP_MD_CTX_new();
        if (!j->ctx || EVP_DigestInit_ex(j->ctx, md, nullptr) != 1)
        {
            status(q, fx_failure);
            return;
        }
        auto step = std::make_shared<std::function<void()>>();
        std::weak_ptr<std::function<void()>> weak = step;
        *step = [this, alive, q, share, key, j, md, answer, weak]()
        {
            auto again = weak.lock();
            if (!*alive || !again)
                return;
            if (j->at >= j->block_end)
            {
                unsigned char d[EVP_MAX_MD_SIZE];
                unsigned int dn = 0;
                EVP_DigestFinal_ex(j->ctx, d, &dn);
                j->out.append(reinterpret_cast<const char*>(d), dn);
                if (j->at >= j->end)
                {
                    answer(j->out);
                    return;
                }
                EVP_DigestInit_ex(j->ctx, md, nullptr);
                j->block_end = std::min<uint64_t>(j->end, j->at + j->block);
            }
            const auto n = static_cast<uint32_t>(std::min<uint64_t>(1u << 20, j->block_end - j->at));
            j->buf.resize(n);
            m_store.read_into(m_who, share, key, j->at, n, j->buf.data(), [this, alive, q, j, again](fs::fs_err e, uint32_t got)
            {
                if (!*alive)
                    return;
                if (e != fs::fs_err::ok || got == 0)
                {
                    status_of(q, e != fs::fs_err::ok ? e : fs::fs_err::io);
                    return;
                }
                EVP_DigestUpdate(j->ctx, j->buf.data(), got);
                j->at += got;
                (*again)();
            });
        };
        if (start >= end)
        {
            // An empty range: one hash of nothing.
            j->block_end = start;
        }
        (*step)();
    });
}

void session::do_copy_data(const req_ptr& q)
{
    ssh::wire_reader& r = q->r;
    const std::string src_h(r.string(64));
    const uint64_t from = r.u64();
    uint64_t len = r.u64();
    const std::string dst_h(r.string(64));
    const uint64_t to = r.u64();
    handle_state* src = handle_of(src_h);
    handle_state* dst = handle_of(dst_h);
    if (!r.ok() || !src || !dst || src->dir || dst->dir)
    {
        status(q, fx_failure, "Invalid handle");
        return;
    }
    if (!src->readable || !dst->writable)
    {
        status(q, fx_permission_denied);
        return;
    }
    const uint32_t sid = bytes::load_be32(src_h.data()), did = bytes::load_be32(dst_h.data());
    auto alive = m_alive;
    // The source's size as its open sees it, then the copy: the file system's own where the source's bytes are its
    // committed ones, else a MiB at a time through memory.
    const auto copy = [this, alive, q, sid, did, from, to](uint64_t n)
    {
        with_staging(did, [this, alive, q, sid, did, from, to, n](fs::fs_err e, std::shared_ptr<fs::staging> dst_st)
        {
            if (!*alive)
                return;
            if (e != fs::fs_err::ok)
            {
                status_of(q, e);
                return;
            }
            if (const auto d = m_handles.find(did); d != m_handles.end())
            {
                d->second.dirty = true;
                if (d->second.h)
                    d->second.h->written();
            }
            struct job
            {
                uint64_t from, to, left;
                std::string buf;
            };
            auto j = std::make_shared<job>(job{from, to, n, {}});
            auto step = std::make_shared<std::function<void()>>();
            std::weak_ptr<std::function<void()>> weak = step;
            *step = [this, alive, q, sid, j, dst_st, weak]()
            {
                auto self = weak.lock();
                if (!*alive || !self)
                    return;
                if (j->left == 0)
                {
                    status(q, fx_ok);
                    return;
                }
                const uint32_t piece = static_cast<uint32_t>(std::min<uint64_t>(j->left, 1u << 20));
                j->buf.resize(piece);
                const auto got = [this, alive, q, j, dst_st, self](fs::fs_err re, uint32_t g)
                {
                    if (!*alive)
                        return;
                    if (re != fs::fs_err::ok || g == 0)
                    {
                        status_of(q, re != fs::fs_err::ok ? re : fs::fs_err::io);
                        return;
                    }
                    dst_st->write(j->to, std::string_view(j->buf).substr(0, g), [this, alive, q, j, g, self](fs::fs_err we)
                    {
                        if (!*alive)
                            return;
                        if (we != fs::fs_err::ok)
                        {
                            status_of(q, we);
                            return;
                        }
                        j->from += g;
                        j->to += g;
                        j->left -= g;
                        (*self)();
                    });
                };
                const auto s = m_handles.find(sid);
                if (s == m_handles.end())
                {
                    status(q, fx_failure, "Invalid handle");
                    return;
                }
                if (s->second.st)
                    s->second.st->read_into(j->from, piece, j->buf.data(), got);
                else if (s->second.h)
                    s->second.h->read_into(j->from, piece, j->buf.data(), got);
                else
                    m_store.read_into(m_who, s->second.share, s->second.key, j->from, piece, j->buf.data(), got);
            };
            const auto s = m_handles.find(sid);
            const bool pinned = s != m_handles.end() && s->second.h && (!s->second.st || s->second.st->settled());
            if (!pinned || n == 0)
            {
                (*step)();
                return;
            }
            dst_st->copy_from(s->second.h, from, n, to, [this, alive, q, step](fs::fs_err ce)
            {
                if (!*alive)
                    return;
                if (ce == fs::fs_err::not_supported)
                {
                    (*step)();
                    return;
                }
                status_of(q, ce);
            });
        });
    };
    if (src->st)
    {
        const uint64_t size = src->st->size();
        copy(len == 0 ? (from < size ? size - from : 0) : len);
        return;
    }
    m_store.stat(m_who, src->share, src->key, [this, alive, q, from, len, copy](fs::node n)
    {
        if (!*alive)
            return;
        if (n.err != fs::fs_err::ok)
        {
            status_of(q, n.err);
            return;
        }
        // A length of 0 is to the end; past it, what there is.
        const uint64_t avail = from < n.size ? n.size - from : 0;
        copy(len == 0 ? avail : std::min(len, avail));
    });
}

}   // namespace socketley::storage::sftp
