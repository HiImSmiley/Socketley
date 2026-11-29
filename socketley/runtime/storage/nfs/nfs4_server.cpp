#include "nfs4_server.h"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <cstdio>
#include <cstring>

#include <unistd.h>

#include <openssl/rand.h>

#include "nfs4_proto.h"
#include "../../../shared/crypto/krb5_gss.h"
#include "../../../shared/crypto/mac.h"
#include "../../../shared/net/oncrpc.h"
#include "../../../shared/storage/fs_names.h"
#include "../../../shared/net/file_send.h"
#include "../../../shared/util/hex.h"
#include "../../../shared/util/wall_clock.h"

namespace socketley::storage::nfs
{

namespace
{

// A file's change attribute (RFC 8881 5.8.1.4): when its bytes were written, its size, and the modify time a client
// set, so a SETATTR of the time alone, or a file set back to an older time, reads as changed.
uint64_t change_of(const fs::node& n)
{
    const uint64_t written = static_cast<uint64_t>(n.version_ms ? n.version_ms : n.mtime_ms);
    return (written << 20 ^ n.size) ^ (static_cast<uint64_t>(n.mtime_ms) * 0x9E3779B97F4A7C15ull);
}

constexpr size_t max_ops = 64;
// The least a channel's ca_maxrequestsize or ca_maxresponsesize may be: an RPC header and a COMPOUND of SEQUENCE and
// one small op, in or out.
constexpr uint32_t min_channel_bytes = 128;
constexpr uint32_t max_io = 1u << 20;
// The "other" of the special stateids: all zero (anonymous) and all ones (READ bypass).
const std::string zero12(12, '\0');
const std::string ones12(12, '\xff');
// The anonymous stateid (all zeros) or the READ bypass one (all ones), which name no state (RFC 8881 8.2.3).
bool special_stateid(std::string_view sid)
{
    if (sid.size() != 16)
        return false;
    const std::string_view other = sid.substr(4);
    const uint32_t seqid = bytes::load_be32(sid.data());
    return (seqid == 0 && other == zero12) || (seqid == ~0u && other == ones12);
}

std::string random_bytes(size_t n)
{
    std::string s(n, '\0');
    if (RAND_bytes(reinterpret_cast<unsigned char*>(s.data()), static_cast<int>(n)) != 1)
        for (size_t i = 0; i < n; ++i)
            s[i] = static_cast<char>(i * 131 + 7);
    return s;
}

// An nfstime4 (RFC 8881 3.3.1): the seconds, signed, and the nanoseconds past them, 0 to 999999999 -- before 1970 the
// seconds one lower and the nanoseconds counted up from there; `sub_ns` the ns past `ms` (under a ms).
void put_time(xdr::writer& w, int64_t ms, uint32_t sub_ns = 0)
{
    int64_t secs = ms / 1000, rest_ms = ms % 1000;
    if (rest_ms < 0)
    {
        secs -= 1;
        rest_ms += 1000;
    }
    w.u64(static_cast<uint64_t>(secs));
    w.u32(static_cast<uint32_t>(rest_ms * 1000000 + sub_ns));
}

// One of the times the fs part keeps (a FILETIME, where `bit` is set in the node's), else the modify time in ms.
void put_kept_time(xdr::writer& w, const fs::node& n, uint8_t bit, int64_t ft, int64_t mtime_ms)
{
    if (!(n.times_set & bit))
    {
        put_time(w, mtime_ms);
        return;
    }
    uint32_t nsec = 0;
    const int64_t secs = fs::seconds_of_filetime(ft, &nsec);
    w.u64(static_cast<uint64_t>(secs));
    w.u32(nsec);
}

// A bitmap4: its words, each bit an attribute.
std::vector<uint32_t> read_bitmap(xdr::reader& r)
{
    std::vector<uint32_t> b;
    const uint32_t n = r.count(8);
    for (uint32_t i = 0; i < n && r.ok(); ++i)
        b.push_back(r.u32());
    return b;
}

bool has(const std::vector<uint32_t>& b, uint32_t bit)
{
    return bit / 32 < b.size() && (b[bit / 32] >> (bit % 32) & 1);
}

void set(std::vector<uint32_t>& b, uint32_t bit)
{
    if (b.size() <= bit / 32)
        b.resize(bit / 32 + 1, 0);
    b[bit / 32] |= 1u << (bit % 32);
}

void put_bitmap(xdr::writer& w, const std::vector<uint32_t>& b)
{
    size_t n = b.size();
    while (n && b[n - 1] == 0)
        --n;
    w.u32(static_cast<uint32_t>(n));
    for (size_t i = 0; i < n; ++i)
        w.u32(b[i]);
}

const std::vector<uint32_t>& supported(uint32_t minor);

const std::vector<uint32_t>& supported_41()
{
    static const std::vector<uint32_t> s = []
    {
        std::vector<uint32_t> b;
        for (const uint32_t a : {fa_supported_attrs, fa_type, fa_fh_expire_type, fa_change, fa_size, fa_link_support,
                                 fa_symlink_support, fa_named_attr, fa_fsid, fa_unique_handles, fa_lease_time,
                                 fa_rdattr_error, fa_acl, fa_aclsupport, fa_archive, fa_hidden, fa_quota_avail_hard,
                                 fa_quota_avail_soft, fa_quota_used, fa_system, fa_time_create, fa_time_access_set,
                                 fa_time_modify_set, fa_cansettime, fa_case_insensitive,
                                 fa_case_preserving, fa_chown_restricted, fa_filehandle, fa_fileid, fa_files_avail,
                                 fa_files_free, fa_files_total, fa_homogeneous, fa_maxfilesize, fa_maxlink,
                                 fa_maxname, fa_maxread, fa_maxwrite, fa_mode, fa_no_trunc, fa_numlinks, fa_owner,
                                 fa_owner_group, fa_rawdev, fa_space_avail, fa_space_free, fa_space_total,
                                 fa_space_used, fa_time_access, fa_time_delta, fa_time_metadata, fa_time_modify,
                                 fa_mounted_on_fileid, fa_suppattr_exclcreat})
            set(b, a);
        return b;
    }();
    return s;
}

const std::vector<uint32_t>& supported(uint32_t minor)
{
    static const std::vector<uint32_t> s42 = []
    {
        std::vector<uint32_t> b = supported_41();
        set(b, fa_clone_blksize);
        set(b, fa_xattr_support);
        return b;
    }();
    return minor >= 2 ? s42 : supported_41();
}

// Zeros a write of them is made from, where a file cannot hold a hole.
const std::string& zeros()
{
    static const std::string z(1u << 20, '\0');
    return z;
}

constexpr uint32_t same_status()
{
    return status::same;
}

constexpr uint32_t union_notsupp_status()
{
    return 10090;
}

void put_change_info(xdr::writer& w)
{
    // Not atomic: the client looks again.
    w.boolean(false);
    w.u64(0);
    w.u64(1);
}

std::string parent_key(std::string_view key)
{
    // "a/b/c" -> "a/b/", "a/b/" -> "a/", "c" -> "".
    if (!key.empty() && key.back() == '/')
        key.remove_suffix(1);
    const size_t slash = key.rfind('/');
    return slash == std::string_view::npos ? std::string() : std::string(key.substr(0, slash + 1));
}

// callback_sec_parms4<> (CREATE_SESSION, BACKCHANNEL_CTL): each a flavor and its body; the first of AUTH_NONE and
// AUTH_SYS is the one callbacks are made with, AUTH_SYS's credential kept for them. ~0u: neither was offered.
uint32_t read_cb_sec(xdr::reader& r, state_table::session& to)
{
    uint32_t chosen = ~0u;
    for (uint32_t n = r.count(8); n && r.ok(); --n)
    {
        const uint32_t flavor = r.u32();
        const bool take = chosen == ~0u && (flavor == oncrpc::auth_none || flavor == oncrpc::auth_sys);
        if (take)
            chosen = flavor;
        if (flavor == oncrpc::auth_sys)
        {
            r.u32();   // stamp
            std::string machine(r.opaque(255));
            const uint32_t uid = r.u32();
            const uint32_t gid = r.u32();
            std::vector<uint32_t> gids;
            for (uint32_t g = r.count(16); g && r.ok(); --g)
                gids.push_back(r.u32());
            if (take)
            {
                to.cb_machine = std::move(machine);
                to.cb_uid = uid;
                to.cb_gid = gid;
                to.cb_gids = std::move(gids);
            }
        }
        else if (flavor == oncrpc::rpcsec_gss)
        {
            r.u32();
            r.opaque(1024);
            r.opaque(1024);
        }
    }
    return chosen;
}

// A name looked up as SMB's CREATE looks it up: in a share that ignores case (share::case_sensitive off, which
// fa_case_insensitive tells the client), a name not there in its own spelling finds the key that differs from it only in
// case (fs::backing::resolve), and `cb` is told the key the name stands for.
void stat_folded(fs::backing& store, const fs::who& w, const fs::share& s, std::string key,
                 std::function<void(std::string, fs::node)> cb)
{
    store.stat(w, s, key, [&store, w, s, key, cb](fs::node n)
    {
        if (n.err != fs::fs_err::not_found || s.case_sensitive)
        {
            cb(key, std::move(n));
            return;
        }
        store.resolve(w, s, key, [&store, w, s, key, cb, n = std::move(n)](std::string found) mutable
        {
            if (found == key)
            {
                cb(key, std::move(n));
                return;
            }
            store.stat(w, s, found, [found, cb](fs::node n2) { cb(found, std::move(n2)); });
        });
    });
}

}   // namespace

connection::connection(const nfs_config& cfg, state_table& st, fs::backing& store, std::string peer, send_fn send)
    : m_cfg(cfg), m_st(st), m_store(store), m_peer(std::move(peer)), m_send(std::move(send)),
      m_alive(std::make_shared<bool>(true))
{
}

connection::~connection()
{
    *m_alive = false;
}

uint32_t connection::status_of(fs::fs_err e) const
{
    switch (e)
    {
        case fs::fs_err::ok:            return ok;
        case fs::fs_err::not_found:     return noent;
        case fs::fs_err::exists:        return exist;
        case fs::fs_err::not_dir:       return notdir;
        case fs::fs_err::is_dir:        return isdir;
        case fs::fs_err::not_empty:     return notempty;
        case fs::fs_err::access:
        case fs::fs_err::virus:         return access;
        case fs::fs_err::sharing:       return share_denied;
        case fs::fs_err::lock_conflict: return denied;
        case fs::fs_err::name_invalid:  return badname;
        case fs::fs_err::too_long:      return nametoolong;
        case fs::fs_err::no_space:      return nospc;
        case fs::fs_err::quota:         return dquot;
        case fs::fs_err::stale:         return stale;
        case fs::fs_err::cross_share:   return xdev;
        case fs::fs_err::busy:          return delay;
        case fs::fs_err::read_only:     return rofs;
        case fs::fs_err::too_large:     return fbig;
        case fs::fs_err::not_supported: return notsupp;
        case fs::fs_err::delete_pending: return file_open;
        default:                        return io;
    }
}

const std::vector<fs::share>& connection::my_shares()
{
    // Asked again at most once a second, and for another principal (a second RPCSEC_GSS user on the connection).
    const int64_t now = socketley::wall::now_ms_coarse();
    if (m_principal.empty() && m_principal_of)
        m_principal = m_principal_of();
    if (!m_shares_at || now - m_shares_at >= 1000 || m_shares_for != principal())
    {
        fs::who w;
        w.address = m_peer;
        w.protocol = "nfs";
        w.principal = principal();
        m_shares = m_store.shares(w);
        m_shares_at = now;
        m_shares_for = principal();
    }
    return m_shares;
}

fs::who connection::who_for(const fs::share& s) const
{
    fs::who w;
    w.user = s.squash;
    w.account = s.squash_account;
    w.address = m_peer;
    w.protocol = "nfs";
    w.principal = principal();
    return w;
}

// ─── RPCSEC_GSS ─────────────────────────────────────────────────────────────

bool state_table::gss_take(gss_context& g, uint32_t seq)
{
    const auto bit = [&g](uint32_t i) -> bool { return (g.seen[i / 64] >> (i % 64)) & 1; };
    const auto set = [&g](uint32_t i) { g.seen[i / 64] |= uint64_t{1} << (i % 64); };
    if (seq > g.seq_high || (g.seq_high == 0 && g.seen[0] == 0 && g.seen[1] == 0))
    {
        // The window slides up: what falls out of it is forgotten.
        const uint32_t by = seq - g.seq_high;
        std::array<uint64_t, 2> next{};
        if (by < gss_window)
            for (uint32_t i = 0; i + by < gss_window; ++i)
                if (bit(i))
                    next[(i + by) / 64] |= uint64_t{1} << ((i + by) % 64);
        g.seen = next;
        g.seq_high = seq;
        set(0);
        return true;
    }
    const uint32_t back = g.seq_high - seq;
    if (back >= gss_window || bit(back))
        return false;
    set(back);
    return true;
}

void connection::gss_init(uint32_t xid, std::string token)
{
    fs::who w;
    w.address = m_peer;
    w.protocol = "nfs";
    // An exclusive record: nothing else runs while the context is made.
    ++m_in_flight;
    m_exclusive = true;
    auto alive = m_alive;
    m_store.accept_kerberos(w, std::move(token), [this, alive, xid](fs::kerberos_check k)
    {
        if (!*alive)
            return;
        std::string handle(16, '\0');
        const bool fresh = RAND_bytes(reinterpret_cast<unsigned char*>(handle.data()), 16) == 1;
        if (!k.ok || !fresh || k.key_etype == 0 || m_st.gss.size() >= state_table::max_gss)
        {
            // GSS_S_FAILURE, and the KRB-ERROR the client is to be told.
            m_send(oncrpc::accepted(xid, oncrpc::accept_success,
                                    oncrpc::gss_init_res({}, 0x000D0000u, 0, 0, k.error_token)));
        }
        else
        {
            state_table::gss_context g;
            g.key = krb5::key{k.key_etype, k.key};
            g.user = k.username;
            g.used_ms = socketley::wall::now_ms_coarse();
            xdr::writer win;
            win.u32(state_table::gss_window);
            const std::string verf = krb5::gss::get_mic(g.key, g.sent++, win.out());
            m_st.gss.emplace(handle, std::move(g));
            m_send(oncrpc::accepted(xid, oncrpc::accept_success,
                                    oncrpc::gss_init_res(handle, 0, 0, state_table::gss_window, k.answer),
                                    0, 0, oncrpc::rpcsec_gss, verf));
        }
        record_done();
    });
}

bool connection::gss_call(std::string_view record, const oncrpc::call& call, compound& c, std::string& args)
{
    oncrpc::gss_cred g;
    oncrpc::parse_gss_cred(call.cred, g);
    const auto it = m_st.gss.find(std::string(g.handle));
    if (it == m_st.gss.end())
    {
        m_send(oncrpc::auth_error(call.xid, oncrpc::rpcsec_gss_credproblem));
        return false;
    }
    state_table::gss_context& ctx = it->second;
    uint64_t mic_seq = 0;
    if (g.seq >= oncrpc::gss_maxseq)
    {
        m_st.gss.erase(it);
        m_send(oncrpc::auth_error(call.xid, oncrpc::rpcsec_gss_ctxproblem));
        return false;
    }
    if (call.verf_flavor != oncrpc::rpcsec_gss ||
        !krb5::gss::verify_mic(ctx.key, oncrpc::gss_signed_header(record, call), call.verf, mic_seq))
    {
        m_send(oncrpc::auth_error(call.xid, oncrpc::rpcsec_gss_credproblem));
        return false;
    }
    // A call outside the window, or one taken already, is dropped without a word (RFC 2203 5.3.3.1).
    if (!state_table::gss_take(ctx, g.seq))
        return false;
    ctx.used_ms = socketley::wall::now_ms_coarse();
    xdr::writer seqw;
    seqw.u32(g.seq);
    const std::string verf = krb5::gss::get_mic(ctx.key, ctx.sent++, seqw.out());
    if (g.proc == oncrpc::gss_destroy)
    {
        m_send(oncrpc::accepted(call.xid, oncrpc::accept_success, {}, 0, 0, oncrpc::rpcsec_gss, verf));
        m_st.gss.erase(it);
        return false;
    }
    // The arguments as the service carries them: plain, behind a MIC of themselves and their sequence number, or
    // sealed with it.
    std::string body;
    if (g.service == oncrpc::gss_svc_none)
        body.assign(call.args);
    else
    {
        xdr::reader r(call.args);
        std::string data;
        uint64_t s = 0;
        bool ok = false;
        if (g.service == oncrpc::gss_svc_integrity)
        {
            const std::string_view integ = r.opaque(oncrpc::max_record);
            const std::string_view mic = r.opaque(1024);
            ok = r.ok() && krb5::gss::verify_mic(ctx.key, integ, mic, s) && (data.assign(integ), true);
        }
        else
        {
            const std::string_view sealed = r.opaque(oncrpc::max_record);
            ok = r.ok() && krb5::gss::unwrap(ctx.key, sealed, data, s);
        }
        xdr::reader d(data);
        if (!ok || d.u32() != g.seq || !d.ok())
        {
            m_send(oncrpc::accepted(call.xid, oncrpc::garbage_args, {}, 0, 0, oncrpc::rpcsec_gss, verf));
            return false;
        }
        body.assign(d.rest());
    }
    c.gss = true;
    c.gss_handle.assign(g.handle);
    c.gss_key = ctx.key;
    c.gss_seq = g.seq;
    c.gss_service = g.service;
    c.gss_user = ctx.user;
    // A NULL in the context (a client's ping): its empty result carried as the call was, signed or sealed with the
    // sequence number (RFC 2203 5.3.3.4) -- an empty body under integrity or privacy no client can open.
    if (call.proc == proc_null)
    {
        c.xid = call.xid;
        m_send(gss_reply(c, {}));
        return false;
    }
    args = std::move(body);
    return true;
}

std::string connection::gss_reply(const compound& c, std::string_view body)
{
    uint64_t sent = 0;
    if (const auto it = m_st.gss.find(c.gss_handle); it != m_st.gss.end())
    {
        sent = it->second.sent;
        it->second.sent += 2;
    }
    xdr::writer seqw;
    seqw.u32(c.gss_seq);
    const std::string verf = krb5::gss::get_mic(c.gss_key, sent, seqw.out());
    if (c.gss_service == oncrpc::gss_svc_none)
        return oncrpc::accepted(c.xid, oncrpc::accept_success, body, 0, 0, oncrpc::rpcsec_gss, verf);
    xdr::writer data;
    data.u32(c.gss_seq);
    data.raw(body);
    xdr::writer out;
    if (c.gss_service == oncrpc::gss_svc_integrity)
    {
        out.opaque(data.out());
        out.opaque(krb5::gss::get_mic(c.gss_key, sent + 1, data.out()));
    }
    else
        out.opaque(krb5::gss::wrap(c.gss_key, sent + 1, data.out()));
    return oncrpc::accepted(c.xid, oncrpc::accept_success, out.out(), 0, 0, oncrpc::rpcsec_gss, verf);
}

// ─── Filehandles ────────────────────────────────────────────────────────────

std::string connection::encode_fh(const fh& f) const
{
    // kind (0 pseudo-root, 1 folder by key, 2 file by id), the share's id, then the key or the file id and its
    // generation; an HMAC over it.
    xdr::writer w;
    std::string body;
    if (f.pseudo_root)
        body.assign(1, '\0');
    else
    {
        body += f.directory ? '\x01' : '\x02';
        bytes::append_be64(body, fs::default_file_id("nfs-share", f.share.name));
        if (f.directory)
            body += f.key.substr(std::min(f.share.prefix.size(), f.key.size()));
        else
        {
            bytes::append_be64(body, f.file_id ? f.file_id : fs::default_file_id(f.share.bucket, f.key));
            if (f.generation != fs::any_generation)
                bytes::append_be32(body, f.generation);
        }
    }
    std::string mac = crypto::hmac_sha256(m_cfg.fh_key, body);
    mac.resize(16);
    return body + mac;
}

bool connection::decode_fh(std::string_view b, fh& out)
{
    out = {};
    if (b.size() < 17 || b.size() > 128)
        return false;
    const std::string_view body = b.substr(0, b.size() - 16);
    std::string mac = crypto::hmac_sha256(m_cfg.fh_key, body);
    mac.resize(16);
    if (!crypto::secure_equal(mac, b.substr(b.size() - 16)))
        return false;
    if (body[0] == '\0')
    {
        out.pseudo_root = true;
        out.directory = true;
        return body.size() == 1;
    }
    if ((body[0] != '\x01' && body[0] != '\x02') || body.size() < 9)
        return false;
    const uint64_t sid = bytes::load_be64(body.data() + 1);
    bool found = false;
    for (const fs::share& s : my_shares())
        if (fs::default_file_id("nfs-share", s.name) == sid)
        {
            out.share = s;
            found = true;
            break;
        }
    if (!found)
        return false;
    if (body[0] == '\x01')
    {
        out.directory = true;
        out.key = out.share.prefix + std::string(body.substr(9));
        return true;
    }
    // A handle given before generations were (17 bytes) finds the file by its id alone.
    if (body.size() != 17 && body.size() != 21)
        return false;
    out.file_id = bytes::load_be64(body.data() + 9);
    if (body.size() == 21)
        out.generation = bytes::load_be32(body.data() + 17);
    return true;
}

// ─── Records ────────────────────────────────────────────────────────────────

void connection::take(std::string record)
{
    // A client queues as many as its slots allow; they are run in order, those of a session side by side, the
    // listener reading no more while queued() is high.
    m_queue.push_back(std::move(record));
    next_record();
}

bool connection::runs_beside(const compound& c) const
{
    // SEQUENCE first: the slot it names keeps it apart from the session's other COMPOUNDs, whatever runs beside it
    // (nconnect runs them side by side over a session's connections as well). The ops it carries are not looked at.
    xdr::reader r = c.args;
    r.opaque(64);
    const uint32_t minor = r.u32();
    const uint32_t n = r.u32();
    const uint32_t first = n ? r.u32() : 0;
    if (!r.ok() || minor < 1 || n == 0 || first != op_sequence)
        return false;
    return m_in_flight == 0 || (minor == m_minor && c.gss_user == m_gss_user);
}

void connection::record_done()
{
    if (m_in_flight)
        --m_in_flight;
    if (m_in_flight == 0)
        m_exclusive = false;
    next_record();
    // Fewer taken: a listener that stopped reading may read again.
    if (m_idle)
        m_idle();
}

void connection::next_record()
{
    // In order: a record that must run alone waits for those running, and those behind it for it.
    while (!m_exclusive)
    {
        if (m_held)
        {
            if (m_in_flight != 0)
                return;
            start(std::move(m_held), false);
            continue;
        }
        if (m_queue.empty() || m_in_flight >= max_parallel)
            return;
        std::string record = std::move(m_queue.front());
        m_queue.pop_front();
        // A REPLY is the client's answer to a callback: nothing waits on it, a recall's DELEGRETURN does the work.
        if (record.size() >= 8 && bytes::load_be32(record.data() + 4) == 1)
            continue;
        oncrpc::call call;
        if (!oncrpc::parse_call(record, call))
            continue;
        if (call.prog != nfs_program)
        {
            m_send(oncrpc::accepted(call.xid, oncrpc::prog_unavail));
            continue;
        }
        if (call.vers != nfs_version)
        {
            m_send(oncrpc::accepted(call.xid, oncrpc::prog_mismatch, {}, 4, 4));
            continue;
        }
        // The RPC-over-TLS probe turns the connection to TLS: not while replies of those running are still to go out.
        if (call.proc == proc_null && call.cred_flavor == oncrpc::auth_tls && m_in_flight != 0)
        {
            m_queue.push_front(std::move(record));
            return;
        }
        // RPCSEC_GSS (RFC 2203): a context begun by a NULL with its AP-REQ, then calls signed or sealed under it.
        auto c = std::make_shared<compound>();
        std::string opened;
        if (call.cred_flavor == oncrpc::rpcsec_gss)
        {
            oncrpc::gss_cred g;
            if (!oncrpc::parse_gss_cred(call.cred, g))
            {
                m_send(oncrpc::auth_error(call.xid, oncrpc::auth_badcred));
                continue;
            }
            if (g.proc == oncrpc::gss_init || g.proc == oncrpc::gss_continue_init)
            {
                xdr::reader r(call.args);
                const std::string token(r.opaque(64 * 1024));
                if (call.proc != proc_null || !r.ok())
                {
                    m_send(oncrpc::accepted(call.xid, oncrpc::garbage_args));
                    continue;
                }
                gss_init(call.xid, token);
                continue;
            }
            if (!gss_call(record, call, *c, opened))
                continue;
        }
        if (call.proc == proc_null)
        {
            // The RPC-over-TLS probe (RFC 9289): STARTTLS and the handshake where the runtime has TLS; else answered
            // as any NULL, which tells the client there is none.
            if (call.cred_flavor == oncrpc::auth_tls && m_upgrade && m_upgrade(call.xid))
                continue;
            m_send(oncrpc::accepted(call.xid, oncrpc::accept_success));
            continue;
        }
        if (call.proc != proc_compound)
        {
            m_send(oncrpc::accepted(call.xid, oncrpc::proc_unavail));
            continue;
        }
        c->xid = call.xid;
        // AUTH_SYS's uid and gid are shown back as the owner of what the client sees, and trusted for nothing.
        if (c->gss)
            c->uid = c->gid = 65534;
        else if (call.cred_flavor == oncrpc::auth_sys)
        {
            oncrpc::auth_sys_cred a;
            if (!oncrpc::parse_auth_sys(call.cred, a))
            {
                m_send(oncrpc::auth_error(call.xid, oncrpc::auth_badcred));
                continue;
            }
            c->uid = a.uid;
            c->gid = a.gid;
        }
        else if (call.cred_flavor == oncrpc::auth_none)
            c->uid = c->gid = 65534;
        else
        {
            m_send(oncrpc::auth_error(call.xid, oncrpc::auth_tooweak));
            continue;
        }
        if (c->gss)
        {
            c->record = std::move(opened);
            c->args = xdr::reader(c->record);
        }
        else
        {
            const size_t args_at = static_cast<size_t>(call.args.data() - record.data());
            c->record = std::move(record);
            c->args = xdr::reader(std::string_view(c->record).substr(args_at));
        }
        const bool beside = runs_beside(*c);
        if (!beside && m_in_flight != 0)
        {
            m_held = std::move(c);
            return;
        }
        start(std::move(c), beside);
    }
}

void connection::start(std::shared_ptr<compound> c, bool beside)
{
    ++m_in_flight;
    m_exclusive = !beside;
    m_gss_user = c->gss_user;
    run(std::move(c));
}

void connection::run(std::shared_ptr<compound> c)
{
    xdr::reader& r = c->args;
    c->tag.assign(r.opaque(64));
    const uint32_t minor = r.u32();
    const uint32_t n = r.u32();
    if (!r.ok())
    {
        m_send(oncrpc::accepted(c->xid, oncrpc::garbage_args));
        record_done();
        return;
    }
    const bool minor_ok = minor >= minor_version && minor <= minor_version_max;
    c->minor = minor;
    m_minor = minor;
    if (!minor_ok || n > max_ops)
    {
        c->status = !minor_ok ? minor_vers_mismatch : too_many_ops;
        c->ops_left = 0;
        finish(std::move(c));
        return;
    }
    c->ops_left = n;
    step(std::move(c));
}

void connection::done(const std::shared_ptr<compound>& c, uint32_t opnum, uint32_t st, std::string_view results)
{
    // A reply that this op's results would take past what the session lets a reply be, or be kept, ends here with
    // REP_TOO_BIG(_TO_CACHE) (RFC 8881 2.10.6.4): the RPC reply's head, the COMPOUND's status, tag and count, the ops
    // before and this one.
    if (c->max_response)
    {
        const size_t reply = 24 + 12 + ((c->tag.size() + 3) & ~size_t{3}) + c->out.out().size() + 8 + results.size();
        if (c->max_cached && reply > c->max_cached)
        {
            st = rep_too_big_to_cache;
            results = {};
        }
        else if (reply > c->max_response)
        {
            st = rep_too_big;
            results = {};
        }
    }
    // The stateid an op gives, the first 16 bytes of its results, becomes the current one; CLOSE's is the invalid.
    if (st == ok)
    {
        if ((opnum == op_open || opnum == op_lock || opnum == op_locku || opnum == op_open_downgrade) &&
            results.size() >= 16)
            c->cur.sid.assign(results.substr(0, 16));
        else if (opnum == op_close)
            c->cur.sid.clear();
    }
    c->out.u32(opnum);
    c->out.u32(st);
    c->out.raw(results);
    ++c->ops_done;
    c->status = st;
    if (st != ok)
        c->ops_left = 0;
    step(c);
}

void connection::step(std::shared_ptr<compound> c)
{
    if (!*m_alive)
        return;
    if (c->ops_left == 0)
    {
        finish(std::move(c));
        return;
    }
    --c->ops_left;
    const uint32_t opnum = c->args.u32();
    if (!c->args.ok())
    {
        done(c, op_illegal, badxdr);
        return;
    }
    // Within a session every COMPOUND opens with SEQUENCE; the few that make or end one stand alone.
    const bool sessionless = opnum == op_exchange_id || opnum == op_create_session || opnum == op_destroy_session ||
                             opnum == op_destroy_clientid || opnum == op_bind_conn_to_session;
    if (c->ops_done == 0 && opnum != op_sequence && !sessionless)
    {
        done(c, opnum, op_not_in_session);
        return;
    }
    // One of those without SEQUENCE before it is the COMPOUND's only op: with more after it, it is NOT_ONLY_OP
    // itself, as is whatever would follow it. After
    // SEQUENCE, EXCHANGE_ID, CREATE_SESSION, DESTROY_SESSION and DESTROY_CLIENTID may run (RFC 8881 18.35.3, 18.36.3,
    // 18.37.3, 18.50.3); BIND_CONN_TO_SESSION never (18.34.3), and SEQUENCE comes first or not at all.
    if ((c->ops_done == 0 && sessionless && c->ops_left > 0) || (c->ops_done > 0 && !c->sequenced))
    {
        done(c, opnum, not_only_op);
        return;
    }
    if (c->ops_done > 0 && (opnum == op_sequence || opnum == op_bind_conn_to_session))
    {
        done(c, opnum, opnum == op_sequence ? sequence_pos : not_only_op);
        return;
    }
    // NFSv4.2's operations are not in 4.1.
    if (c->minor < 2 && opnum >= op_allocate && opnum <= op_removexattr)
    {
        done(c, op_illegal, op_illegal_status);
        return;
    }
    // A filehandle of a file removed while open is good for ending that open and its locks, stale to the rest.
    if (c->has_cur && c->cur.gone && opnum != op_close && opnum != op_locku && opnum != op_delegreturn &&
        opnum != op_putfh && opnum != op_putrootfh && opnum != op_putpubfh && opnum != op_savefh &&
        opnum != op_restorefh && opnum != op_getfh && opnum != op_free_stateid && opnum != op_test_stateid)
    {
        done(c, opnum, stale);
        return;
    }
    switch (opnum)
    {
        case op_exchange_id:     do_exchange_id(c); return;
        case op_create_session:  do_create_session(c); return;
        case op_sequence:        do_sequence(c); return;
        case op_destroy_session:
        {
            const std::string_view id = c->args.fixed(16);
            m_st.sessions.erase(std::string(id));
            done(c, opnum, c->args.ok() ? ok : badxdr);
            return;
        }
        case op_destroy_clientid:
        {
            const uint64_t id = c->args.u64();
            if (!c->args.ok())
            {
                done(c, opnum, badxdr);
                return;
            }
            // A client ID this server never gave or has let go is a stale one; one that still has a session or
            // state is busy (RFC 8881 18.50.3): DESTROY_SESSION and CLOSE first.
            const auto cl = m_st.clients.find(id);
            if (cl == m_st.clients.end())
            {
                done(c, opnum, stale_clientid);
                return;
            }
            const bool sessions = std::any_of(m_st.sessions.begin(), m_st.sessions.end(),
                                              [id](const auto& p) { return p.second.client == id; });
            const bool states = std::any_of(m_st.states.begin(), m_st.states.end(),
                                            [id](const auto& p) { return p.second.client == id; });
            if (sessions || states)
            {
                done(c, opnum, clientid_busy);
                return;
            }
            m_st.forget(cl->second.owner);
            m_st.clients.erase(cl);
            done(c, opnum, ok);
            return;
        }
        case op_backchannel_ctl:
        {
            // RFC 8881 18.33: the session's callback program and the security its callbacks are made with, anew.
            const uint32_t program = c->args.u32();
            state_table::session sec;
            const uint32_t flavor = read_cb_sec(c->args, sec);
            if (!c->args.ok())
            {
                done(c, opnum, badxdr);
                return;
            }
            const auto ss = m_st.sessions.find(c->session);
            if (ss == m_st.sessions.end())
            {
                done(c, opnum, badsession);
                return;
            }
            if (flavor == ~0u)
            {
                done(c, opnum, encr_alg_unsupp);
                return;
            }
            ss->second.cb_program = program;
            ss->second.cb_flavor = flavor;
            ss->second.cb_uid = sec.cb_uid;
            ss->second.cb_gid = sec.cb_gid;
            ss->second.cb_machine = std::move(sec.cb_machine);
            ss->second.cb_gids = std::move(sec.cb_gids);
            done(c, opnum, ok);
            return;
        }
        case op_bind_conn_to_session:
        {
            const std::string id(c->args.fixed(16));
            const uint32_t dir = c->args.u32();
            c->args.boolean();
            const auto ss = m_st.sessions.find(id);
            if (ss == m_st.sessions.end())
            {
                done(c, opnum, badsession);
                return;
            }
            // CDFC4_BACK (2) and CDFC4_BACK_OR_BOTH (7) put the back channel here; the fore channel is any connection.
            const bool back = (dir == 2 || dir == 7) && ss->second.cb_program;
            if (back)
            {
                ss->second.back_send = m_send;
                ss->second.back_alive = m_alive;
            }
            xdr::writer w;
            w.fixed(id);
            w.u32(back ? 3 : 1);   // CDFS4_BOTH, CDFS4_FORE
            w.boolean(false);
            done(c, opnum, ok, w.out());
            return;
        }
        case op_reclaim_complete:
        {
            // What this client had before the start is back: the grace period ends once every such client says so.
            // Of one file system (rca_one_fs), as after a migration, which this server does not do: nothing to end,
            // and not the client's own RECLAIM_COMPLETE (RFC 8881 18.51.3).
            if (c->args.boolean())
            {
                done(c, opnum, !c->args.ok() ? badxdr : c->has_cur ? ok : nofilehandle);
                return;
            }
            const auto s = m_st.sessions.find(c->session);
            const auto cl = s == m_st.sessions.end() ? m_st.clients.end() : m_st.clients.find(s->second.client);
            if (cl == m_st.clients.end())
            {
                done(c, opnum, badsession);
                return;
            }
            if (cl->second.reclaim_done)
            {
                done(c, opnum, complete_already);
                return;
            }
            cl->second.reclaim_done = true;
            m_st.reclaimable.erase(cl->second.owner);
            done(c, opnum, ok);
            return;
        }
        case op_secinfo_no_name:
        case op_secinfo:
        {
            uint32_t style = 0;
            if (opnum == op_secinfo)
                c->args.opaque(255);
            else
                style = c->args.u32();
            if (!c->args.ok())
            {
                done(c, opnum, badxdr);
                return;
            }
            if (!c->has_cur)
            {
                done(c, opnum, nofilehandle);
                return;
            }
            // SECINFO_STYLE4_PARENT of the root has no parent to name.
            if (opnum == op_secinfo_no_name && style == 1 && c->cur.pseudo_root)
            {
                done(c, opnum, noent);
                return;
            }
            // Both consume the current filehandle (RFC 8881 2.6.3.1.1.8): what a client asks next names its own.
            c->has_cur = false;
            c->cur = fh{};
            // Kerberos first where the storage takes tickets (krb5p, krb5i, krb5: RPCSEC_GSS over RFC 4121's
            // mechanism), then AUTH_SYS.
            xdr::writer w;
            const bool krb = m_store.kerberos_ready();
            w.u32(krb ? 4 : 1);
            if (krb)
                for (const uint32_t svc : {oncrpc::gss_svc_privacy, oncrpc::gss_svc_integrity, oncrpc::gss_svc_none})
                {
                    w.u32(oncrpc::rpcsec_gss);
                    w.opaque(std::string_view("\x2A\x86\x48\x86\xF7\x12\x01\x02\x02", 9));
                    w.u32(0);
                    w.u32(svc);
                }
            w.u32(oncrpc::auth_sys);
            done(c, opnum, ok, w.out());
            return;
        }
        case op_putrootfh:
        case op_putpubfh:        do_putrootfh(c); return;
        case op_putfh:           do_putfh(c); return;
        case op_getfh:           do_getfh(c); return;
        case op_savefh:
            if (!c->has_cur)
            {
                done(c, opnum, nofilehandle);
                return;
            }
            c->saved = c->cur;
            c->has_saved = true;
            done(c, opnum, ok);
            return;
        case op_restorefh:
            if (!c->has_saved)
            {
                done(c, opnum, restorefh);
                return;
            }
            c->cur = c->saved;
            c->has_cur = true;
            done(c, opnum, ok);
            return;
        case op_lookup:          do_lookup(c, false); return;
        case op_lookupp:         do_lookup(c, true); return;
        case op_getattr:         do_getattr(c); return;
        case op_access:          do_access(c); return;
        case op_readdir:         do_readdir(c); return;
        case op_open:            do_open(c); return;
        case op_close:           do_close(c); return;
        case op_read:            do_read(c); return;
        case op_write:           do_write(c); return;
        case op_commit:          do_commit(c); return;
        case op_create:          do_create(c); return;
        case op_remove:          do_remove(c); return;
        case op_rename:          do_rename(c); return;
        case op_setattr:         do_setattr(c); return;
        case op_readlink:        do_readlink(c); return;
        case op_lock:
        case op_lockt:
        case op_locku:           do_lock(c, opnum); return;
        case op_test_stateid:    do_test_stateid(c); return;
        case op_open_downgrade:  do_open_downgrade(c); return;
        case op_verify:          do_verify(c, true); return;
        case op_nverify:         do_verify(c, false); return;
        case op_allocate:
        case op_deallocate:      do_allocate(c, opnum); return;
        case op_copy:            do_copy(c, false); return;
        case op_clone:           do_copy(c, true); return;
        case op_seek:            do_seek(c); return;
        case op_read_plus:       do_read_plus(c); return;
        case op_io_advise:
        {
            // Hints taken and none followed: the store's own read-ahead and caching stand.
            c->args.fixed(16);
            c->args.u64();
            c->args.u64();
            read_bitmap(c->args);
            xdr::writer w;
            w.u32(0);
            done(c, opnum, c->args.ok() ? ok : badxdr, c->args.ok() ? std::string_view(w.out()) : std::string_view{});
            return;
        }
        case op_getxattr:
        case op_setxattr:
        case op_listxattrs:
        case op_removexattr:     do_xattr(c, opnum); return;
        case op_free_stateid:
        {
            std::string sid;
            if (!take_stateid(*c, sid))
            {
                done(c, opnum, bad_stateid);
                return;
            }
            const std::string other(sid.substr(std::min<size_t>(4, sid.size())));
            if (!c->args.ok())
            {
                done(c, opnum, badxdr);
                return;
            }
            // A lock state is let go; an open or a delegation is ended by CLOSE or DELEGRETURN, not here (RFC 8881
            // 18.38.3: NFS4ERR_LOCKS_HELD), and a stateid this table does not have is a bad one.
            const auto it = m_st.states.find(other);
            if (it == m_st.states.end())
            {
                done(c, opnum, bad_stateid);
                return;
            }
            // A revoked delegation is the client's to free (RFC 8881 8.2.4).
            if (it->second.revoked)
            {
                if (const auto cl = m_st.clients.find(it->second.client); cl != m_st.clients.end() && cl->second.revoked)
                    --cl->second.revoked;
                m_st.states.erase(it);
                done(c, opnum, ok);
                return;
            }
            if (it->second.lock_of.empty())
            {
                done(c, opnum, locks_held);
                return;
            }
            m_st.states.erase(it);
            done(c, opnum, ok);
            return;
        }
        case op_delegreturn:
        {
            std::string sid;
            const bool sid_known = take_stateid(*c, sid);
            if (!c->args.ok())
            {
                done(c, opnum, badxdr);
                return;
            }
            if (!sid_known)
            {
                done(c, opnum, bad_stateid);
                return;
            }
            const auto it = m_st.states.find(sid.substr(4));
            if (it == m_st.states.end() || !it->second.deleg)
            {
                done(c, opnum, bad_stateid);
                return;
            }
            if (it->second.revoked)
            {
                done(c, opnum, deleg_revoked);
                return;
            }
            if (it->second.handle)
                it->second.handle->closing([](bool, bool) {});
            m_st.states.erase(it);
            done(c, opnum, ok);
            return;
        }
        case op_release_lockowner:
            c->args.u64();
            c->args.opaque(1024);
            done(c, opnum, ok);
            return;
        default:
            // Delegations, layouts (pNFS), named attributes, links, server-to-server copies: not had.
            done(c, opnum == op_illegal || opnum > op_removexattr ? op_illegal : opnum,
                 opnum == op_illegal || opnum > op_removexattr ? op_illegal_status : notsupp);
            return;
    }
}

void connection::finish(std::shared_ptr<compound> c)
{
    xdr::writer body;
    body.u32(c->status);
    body.opaque(c->tag);
    body.u32(c->ops_done);
    body.raw(c->out.out());
    // The slot keeps the reply, which a retry of its sequence id is given again.
    if (c->sequenced)
        if (const auto s = m_st.sessions.find(c->session); s != m_st.sessions.end() && c->slot < s->second.slots.size())
        {
            state_table::slot& sl = s->second.slots[c->slot];
            sl.replied = true;
            sl.reply = body.out();
        }
    c->answered = true;
    m_send(c->gss ? gss_reply(*c, body.out()) : oncrpc::accepted(c->xid, oncrpc::accept_success, body.out()));
    record_done();
}

// ─── Clients and sessions ───────────────────────────────────────────────────

void connection::do_exchange_id(const std::shared_ptr<compound>& c)
{
    xdr::reader& r = c->args;
    const std::string verifier(r.fixed(8));
    const std::string owner(r.opaque(1024));
    const uint32_t flags = r.u32();
    const uint32_t prot = r.u32();
    if (prot != 0)
    {
        // SP4_MACH_CRED / SP4_SSV: not had (their arguments would follow).
        done(c, op_exchange_id, encr_alg_unsupp);
        return;
    }
    const uint32_t impl = r.count(1);
    for (uint32_t i = 0; i < impl && r.ok(); ++i)
    {
        r.opaque(1024);
        r.opaque(1024);
        r.u64();
        r.u32();
    }
    if (!r.ok())
    {
        done(c, op_exchange_id, badxdr);
        return;
    }
    // A flag RFC 8881 18.35 does not define, or the server's own CONFIRMED_R, is no client's to send.
    constexpr uint32_t known = exchgid_supp_move_refer | 0x2 | exchgid_bind_princ_stateid | 0x00070000 | 0x40000000;
    if ((flags & ~known) != 0)
    {
        done(c, op_exchange_id, inval);
        return;
    }
    const bool update = flags & 0x40000000;   // EXCHGID4_FLAG_UPD_CONFIRMED_REC_A
    const std::string princ = principal_key(*c);
    // The owner's confirmed record and its unconfirmed one, which RFC 8881 18.35.5's cases turn on.
    state_table::client* conf = nullptr;
    state_table::client* unconf = nullptr;
    for (auto& [id, cl] : m_st.clients)
        if (cl.owner == owner)
            (cl.confirmed ? conf : unconf) = &cl;
    state_table::client* found = nullptr;
    bool confirmed = false;
    if (update)
    {
        // An update is of a confirmed record, by its principal, with its verifier (case 6; 7 and 8 refused).
        if (!conf)
        {
            done(c, op_exchange_id, noent);
            return;
        }
        if (conf->principal != princ)
        {
            done(c, op_exchange_id, perm);
            return;
        }
        if (conf->verifier != verifier)
        {
            done(c, op_exchange_id, not_same);
            return;
        }
        found = conf;
        confirmed = true;
    }
    else if (conf && conf->verifier == verifier && conf->principal == princ)
    {
        // Case 2: the same client again.
        found = conf;
        confirmed = true;
    }
    else
    {
        // Case 3: another principal names a confirmed record: in use while it has state, else replaced.
        if (conf && conf->principal != princ)
        {
            const uint64_t old = conf->id;
            const bool held = std::any_of(m_st.sessions.begin(), m_st.sessions.end(),
                                          [old](const auto& p) { return p.second.client == old; }) ||
                              std::any_of(m_st.states.begin(), m_st.states.end(),
                                          [old](const auto& p) { return p.second.client == old; });
            if (held)
            {
                done(c, op_exchange_id, clid_inuse);
                return;
            }
            m_st.drop(old);
        }
        // Case 4: an unconfirmed record is replaced; case 5 (a confirmed one with another verifier: a restart): a
        // new record beside it, which replaces it when its CREATE_SESSION confirms it.
        if (unconf)
            m_st.drop(unconf->id);
        if (m_st.clients.size() >= state_table::max_clients)
        {
            done(c, op_exchange_id, delay);
            return;
        }
        state_table::client cl;
        cl.id = (static_cast<uint64_t>(m_cfg.shard & 0xFF) << 56) |
                (static_cast<uint64_t>(m_st.boot & 0xFFFFFF) << 32) | (m_st.next_client++ & 0xFFFFFFFFu);
        cl.owner = owner;
        cl.verifier = verifier;
        cl.principal = princ;
        found = &m_st.clients.emplace(cl.id, cl).first->second;
    }
    found->renewed_ms = socketley::wall::now_ms();
    xdr::writer w;
    w.u64(found->id);
    w.u32(found->create_seq);
    w.u32(exchgid_use_non_pnfs | (confirmed ? exchgid_confirmed_r : 0));
    w.u32(0);   // SP4_NONE
    w.u64(0);   // server_owner minor id
    w.opaque(m_cfg.server_owner);
    w.opaque(m_cfg.server_owner);   // server scope
    w.u32(0);   // no implementation id
    done(c, op_exchange_id, ok, w.out());
}

void connection::do_create_session(const std::shared_ptr<compound>& c)
{
    xdr::reader& r = c->args;
    const uint64_t client_id = r.u64();
    const uint32_t seq = r.u32();
    const uint32_t flags = r.u32();
    // fore and back channel attributes: headerpadsize, maxrequestsize, maxresponsesize, maxresponsesize_cached,
    // maxoperations, maxrequests, rdma_ird<1>
    uint32_t fore[6], back[6];
    for (uint32_t& v : fore)
        v = r.u32();
    for (uint32_t n = r.count(1); n && r.ok(); --n)
        r.u32();
    for (uint32_t& v : back)
        v = r.u32();
    for (uint32_t n = r.count(1); n && r.ok(); --n)
        r.u32();
    const uint32_t cb_program = r.u32();
    state_table::session sec;
    const uint32_t cb_flavor = read_cb_sec(r, sec);
    if (!r.ok())
    {
        done(c, op_create_session, badxdr);
        return;
    }
    // PERSIST, CONN_BACK_CHAN and CONN_RDMA are the flags there are (RFC 8881 18.36.1).
    if (flags & ~0x7u)
    {
        done(c, op_create_session, inval);
        return;
    }
    const auto cl = m_st.clients.find(client_id);
    if (cl == m_st.clients.end())
    {
        done(c, op_create_session, stale_clientid);
        return;
    }
    // A record not confirmed within its lease is gone (RFC 8881 18.35.4).
    if (!cl->second.confirmed &&
        socketley::wall::now_ms() - cl->second.renewed_ms > static_cast<int64_t>(m_cfg.lease_secs) * 1000)
    {
        m_st.drop(client_id);
        done(c, op_create_session, stale_clientid);
        return;
    }
    // The last CREATE_SESSION again: its reply again, whoever asks (RFC 8881 18.36.4).
    if (seq + 1 == cl->second.create_seq && !cl->second.create_reply.empty())
    {
        done(c, op_create_session, ok, cl->second.create_reply);
        return;
    }
    if (seq != cl->second.create_seq)
    {
        done(c, op_create_session, seq_misordered);
        return;
    }
    // A record is confirmed by the principal that made it (RFC 8881 18.36.3: else CLID_INUSE).
    if (!cl->second.confirmed && cl->second.principal != principal_key(*c))
    {
        done(c, op_create_session, clid_inuse);
        return;
    }
    // A channel whose requests or replies could not hold a SEQUENCE is one no COMPOUND goes over (RFC 8881 18.36.3:
    // NFS4ERR_TOOSMALL).
    if (fore[1] < min_channel_bytes || fore[2] < min_channel_bytes || back[1] < min_channel_bytes ||
        back[2] < min_channel_bytes)
    {
        done(c, op_create_session, toosmall);
        return;
    }
    ++cl->second.create_seq;
    // Confirming a client that restarted (case 5) lets its old record go (RFC 8881 18.35.5).
    if (!cl->second.confirmed)
    {
        std::vector<uint64_t> old;
        for (const auto& [id, other] : m_st.clients)
            if (id != client_id && other.owner == cl->second.owner)
                old.push_back(id);
        for (const uint64_t id : old)
            m_st.drop(id);
    }
    cl->second.confirmed = true;
    m_st.record(cl->second.owner);
    state_table::session s;
    s.client = client_id;
    s.minor = c->minor;
    const bool back_chan = (flags & session_conn_back_chan) && cb_flavor != ~0u;
    if (back_chan)
    {
        s.back_send = m_send;
        s.back_alive = m_alive;
        s.cb_program = cb_program;
        s.cb_flavor = cb_flavor;
        s.cb_uid = sec.cb_uid;
        s.cb_gid = sec.cb_gid;
        s.cb_machine = std::move(sec.cb_machine);
        s.cb_gids = std::move(sec.cb_gids);
    }
    const uint32_t slots = std::clamp<uint32_t>(fore[5], 1, state_table::max_slots);
    s.slots.resize(slots);
    s.max_ops = std::clamp<uint32_t>(fore[4], 2, max_ops);
    s.max_request = std::min<uint32_t>(fore[1], max_io + 64 * 1024);
    s.max_response = std::min<uint32_t>(fore[2], max_io + 64 * 1024);
    s.max_cached = std::min<uint32_t>(fore[3], 64 * 1024);
    std::string id = random_bytes(16);
    id[0] = static_cast<char>(m_cfg.shard & 0xFF);
    m_st.sessions[id] = s;
    xdr::writer w;
    w.fixed(id);
    w.u32(seq);
    // The back channel on this connection where it was asked for: delegations are recalled over it.
    w.u32(back_chan ? session_conn_back_chan : 0);
    const uint32_t fore_out[6] = {0, s.max_request, s.max_response, s.max_cached, s.max_ops, slots};
    for (const uint32_t v : fore_out)
        w.u32(v);
    w.u32(0);
    for (const uint32_t v : back)
        w.u32(v);
    w.u32(0);
    cl->second.create_reply = w.out();
    done(c, op_create_session, ok, w.out());
}

void connection::do_sequence(const std::shared_ptr<compound>& c)
{
    xdr::reader& r = c->args;
    const std::string id(r.fixed(16));
    const uint32_t seq = r.u32();
    const uint32_t slotid = r.u32();
    const uint32_t highest = r.u32();
    const bool cache = r.boolean();
    (void)highest;
    if (!r.ok())
    {
        done(c, op_sequence, badxdr);
        return;
    }
    const auto s = m_st.sessions.find(id);
    if (s == m_st.sessions.end())
    {
        done(c, op_sequence, badsession);
        return;
    }
    if (slotid >= s->second.slots.size())
    {
        done(c, op_sequence, badslot);
        return;
    }
    // More ops, or more bytes, than the session's channel takes (RFC 8881 2.10.6.4, 18.46.3); the slot untouched.
    if (c->ops_left + 1 > s->second.max_ops)
    {
        done(c, op_sequence, too_many_ops);
        return;
    }
    if (s->second.max_request && c->record.size() > s->second.max_request)
    {
        done(c, op_sequence, req_too_big);
        return;
    }
    state_table::slot& sl = s->second.slots[slotid];
    // The same sequence id again is a retry, answered from the slot's cache; one past it a new request; else
    // misordered (RFC 8881 2.10.6.1).
    if (seq == sl.seq && !sl.replied && seq != 0)
    {
        // The same request still running (on another connection of the session): asked again later.
        done(c, op_sequence, delay);
        return;
    }
    if (seq == sl.seq && sl.replied && sl.uncached)
    {
        done(c, op_sequence, retry_uncached_rep);
        return;
    }
    if (seq == sl.seq && sl.replied)
    {
        m_send(c->gss ? gss_reply(*c, sl.reply) : oncrpc::accepted(c->xid, oncrpc::accept_success, sl.reply));
        c->ops_left = 0;
        record_done();
        return;
    }
    if (seq != sl.seq + 1)
    {
        done(c, op_sequence, seq_misordered);
        return;
    }
    sl.seq = seq;
    sl.replied = false;
    sl.uncached = false;
    c->sequenced = true;
    c->session = id;
    c->slot = slotid;
    c->seq = seq;
    c->table = &m_st;
    c->cache_this = cache;
    c->max_response = s->second.max_response;
    c->max_cached = cache ? s->second.max_cached : 0;
    if (const auto cl = m_st.clients.find(s->second.client); cl != m_st.clients.end())
        cl->second.renewed_ms = socketley::wall::now_ms();
    xdr::writer w;
    w.fixed(id);
    w.u32(seq);
    w.u32(slotid);
    w.u32(static_cast<uint32_t>(s->second.slots.size() - 1));
    w.u32(static_cast<uint32_t>(s->second.slots.size() - 1));
    // SEQ4_STATUS_RECALLABLE_STATE_REVOKED while the client has a revoked delegation it has not freed.
    const auto holder = m_st.clients.find(s->second.client);
    w.u32(holder != m_st.clients.end() && holder->second.revoked ? 0x40u : 0u);
    done(c, op_sequence, ok, w.out());
}

// ─── Filehandles in the compound ────────────────────────────────────────────

void connection::do_putrootfh(const std::shared_ptr<compound>& c)
{
    c->cur = fh{};
    c->cur.pseudo_root = true;
    c->cur.directory = true;
    c->has_cur = true;
    done(c, op_putrootfh, ok);
}

void connection::do_putfh(const std::shared_ptr<compound>& c)
{
    const std::string_view b = c->args.opaque(128);
    if (!c->args.ok())
    {
        done(c, op_putfh, badxdr);
        return;
    }
    fh f;
    if (!decode_fh(b, f))
    {
        done(c, op_putfh, b.size() >= 17 ? stale : badhandle);
        return;
    }
    if (f.pseudo_root || f.directory)
    {
        c->cur = f;
        c->has_cur = true;
        done(c, op_putfh, ok);
        return;
    }
    // A file by its id: its key now (a rename keeps the id), which the index knows -- and none for a file made again
    // under the id (deleted, and put again under its name), which is another file than the handle's.
    auto alive = m_alive;
    m_store.key_of_id(who_for(f.share), f.share, f.file_id, f.generation, [this, alive, c, f](fs::fs_err e,
                                                                                              std::string key) mutable
    {
        if (!*alive)
            return;
        if (e == fs::fs_err::ok)
        {
            f.key = std::move(key);
            c->cur = f;
            c->has_cur = true;
            done(c, op_putfh, ok);
            return;
        }
        // Removed while this client holds it open (a RENAME over it, RFC 8881 18.26.3): its CLOSE still ends the
        // open (pynfs RNM21), by the key it was opened at; its staging's commit then finds the key changed and leaves
        // what the RENAME put there.
        const auto s = m_st.sessions.find(c->session);
        const state_table::open_state* held = nullptr;
        if (s != m_st.sessions.end())
            for (const auto& [o, st] : m_st.states)
                if (st.client == s->second.client && !st.deleg && st.lock_of.empty() && st.file_id == f.file_id &&
                    st.share.name == f.share.name)
                {
                    held = &st;
                    break;
                }
        if (!held)
        {
            done(c, op_putfh, stale);
            return;
        }
        auto gone = [this, c, f](std::string at) mutable
        {
            f.key = std::move(at);
            f.gone = true;
            c->cur = f;
            c->has_cur = true;
            done(c, op_putfh, ok);
        };
        // Put again under its key (an S3 PUT replaces it), or renamed over, while this client writes it: still the
        // file its open writes, whose commit then goes beside the other's as a conflict copy -- nothing it wrote is
        // lost to a stale handle. An open that only reads it holds a file that is gone.
        if (!held->staging)
        {
            gone(held->key);
            return;
        }
        // Replaced, not removed: a file is there under the key the open writes.
        m_store.stat(who_for(f.share), f.share, held->key, [this, alive, c, f, at = held->key, gone](fs::node n) mutable
        {
            if (!*alive)
                return;
            if (n.err != fs::fs_err::ok)
            {
                gone(at);
                return;
            }
            f.key = at;
            c->cur = f;
            c->has_cur = true;
            done(c, op_putfh, ok);
        });
    });
}

void connection::do_getfh(const std::shared_ptr<compound>& c)
{
    if (!c->has_cur)
    {
        done(c, op_getfh, nofilehandle);
        return;
    }
    xdr::writer w;
    w.opaque(encode_fh(c->cur));
    done(c, op_getfh, ok, w.out());
}

void connection::do_lookup(const std::shared_ptr<compound>& c, bool parent)
{
    const uint32_t opnum = parent ? op_lookupp : op_lookup;
    std::string name;
    if (!parent)
    {
        name.assign(c->args.opaque(255));
        if (!c->args.ok())
        {
            done(c, opnum, badxdr);
            return;
        }
    }
    if (!c->has_cur)
    {
        done(c, opnum, nofilehandle);
        return;
    }
    if (!c->cur.directory)
    {
        // A symbolic link is named apart from other files (RFC 8881 18.14.3, 18.15.3): NFS4ERR_SYMLINK.
        auto alive = m_alive;
        m_store.stat(who_for(c->cur.share), c->cur.share, c->cur.key, [this, alive, c, opnum](fs::node n)
        {
            if (*alive)
                done(c, opnum, n.err == fs::fs_err::ok && !n.link.empty() ? symlink : notdir);
        });
        return;
    }
    if (!parent && (name.empty() || name == "." || name == ".." || name.find('/') != std::string::npos))
    {
        done(c, opnum, name.empty() ? inval : badname);
        return;
    }
    // The pseudo-root holds the shares; a share's root's parent is the pseudo-root.
    if (c->cur.pseudo_root)
    {
        if (parent)
        {
            done(c, opnum, noent);
            return;
        }
        for (const fs::share& s : my_shares())
            if (s.name == name)
            {
                fh f;
                f.share = s;
                f.directory = true;
                f.key = s.prefix;
                c->cur = f;
                done(c, opnum, ok);
                return;
            }
        done(c, opnum, noent);
        return;
    }
    if (parent)
    {
        if (c->cur.key == c->cur.share.prefix)
        {
            c->cur = fh{};
            c->cur.pseudo_root = true;
            c->cur.directory = true;
            done(c, opnum, ok);
            return;
        }
        c->cur.key = parent_key(c->cur.key);
        c->cur.sid.clear();
        done(c, opnum, ok);
        return;
    }
    std::string key;
    std::string folder = c->cur.key;
    if (fs::path_to_key(name, '/', folder, false, key) != fs::fs_err::ok)
    {
        done(c, opnum, badname);
        return;
    }
    const fs::share share = c->cur.share;
    auto alive = m_alive;
    stat_folded(m_store, who_for(share), share, key, [this, alive, c, share](std::string key, fs::node n)
    {
        if (!*alive)
            return;
        if (n.err != fs::fs_err::ok)
        {
            done(c, op_lookup, status_of(n.err));
            return;
        }
        fh f;
        f.share = share;
        f.directory = n.directory;
        f.key = n.directory ? key + "/" : key;
        f.file_id = n.file_id;
        f.generation = n.generation;
        c->cur = f;
        done(c, op_lookup, ok);
    });
}

// ─── Attributes ─────────────────────────────────────────────────────────────

std::string connection::aces_of(const fs::rights_view& v, bool directory) const
{
    // ACE4 masks: read (data, attributes, ACL, named attributes, synchronize, execute/traverse), write beside it (data,
    // append, attributes, named attributes, delete, delete child), and everything (ACL and owner too).
    constexpr uint32_t m_read = 0x1 | 0x8 | 0x20 | 0x80 | 0x20000 | 0x100000;
    constexpr uint32_t m_write = m_read | 0x2 | 0x4 | 0x10 | 0x40 | 0x100 | 0x10000;
    constexpr uint32_t m_full = m_write | 0x40000 | 0x80000;
    const auto mask_of = [](uint8_t g)
    {
        return (g & fs::grant_admin) ? m_full : (g & fs::grant_write) ? m_write : (g & fs::grant_read) ? m_read : 0u;
    };
    // A folder's ACEs are inherited by what is made in it (FILE_INHERIT | DIRECTORY_INHERIT).
    const uint32_t inherit = directory ? 0x1 | 0x2 : 0;
    xdr::writer body;
    uint32_t n = 0;
    const auto add = [&](uint32_t flags, uint32_t mask, std::string who)
    {
        if (!mask)
            return;
        body.u32(0);   // ACE4_ACCESS_ALLOWED_ACE_TYPE
        body.u32(flags | inherit);
        body.u32(mask);
        body.opaque(who);
        ++n;
    };
    add(0, m_full, "OWNER@");
    if (!v.caller.empty())
        add(0, mask_of(v.caller_grants), v.caller + "@" + m_cfg.domain);
    for (const auto& [name, g] : v.named)
    {
        if (name == "*")
            add(0, mask_of(g), "EVERYONE@");
        else if (name.starts_with("group:"))
            add(0x40, mask_of(g), name.substr(6) + "@" + m_cfg.domain);   // ACE4_IDENTIFIER_GROUP
        else
            add(0, mask_of(g), name + "@" + m_cfg.domain);
    }
    xdr::writer w;
    w.u32(n);
    w.raw(body.out());
    return w.take();
}

std::string connection::attrs(const fh& f, const fs::node& n, const std::vector<uint32_t>& want, uint32_t uid,
                              uint32_t gid, uint64_t change, const attr_extras* x) const
{
    std::vector<uint32_t> got;
    xdr::writer v;
    const uint64_t fileid = f.pseudo_root ? 1
                            : f.directory ? fs::default_file_id(f.share.bucket, f.key)
                            : (n.file_id ? n.file_id : fs::default_file_id(f.share.bucket, f.key));
    const uint64_t fsid = f.pseudo_root ? 0 : fs::default_file_id("nfs-share", f.share.name);
    const bool dir = f.directory || n.directory;
    const int64_t mtime = n.mtime_ms ? n.mtime_ms : 0;
    const auto& sup = supported(m_minor);
    // Shown as set where NFS, SFTP or SMB3 POSIX set them; the caller's own ids and the share's default mode otherwise.
    const uint32_t show_uid = n.has_posix ? n.uid : uid, show_gid = n.has_posix ? n.gid : gid;
    const uint32_t mode = n.has_posix ? n.mode & 07777
                          : dir         ? (f.share.read_only ? 0555u : 0755u)
                                        : (f.share.read_only ? 0444u : 0644u);
    for (uint32_t a = 0; a < 32 * std::max<size_t>(want.size(), 1); ++a)
    {
        if (!has(want, a) || !has(sup, a))
            continue;
        // Write-only (time_*_set), or needing what was not fetched (an ACL in a listing): not given.
        if (a == fa_time_access_set || a == fa_time_modify_set || (a == fa_acl && !(x && x->acl)))
            continue;
        set(got, a);
        switch (a)
        {
            case fa_supported_attrs: put_bitmap(v, sup); break;
            case fa_type:            v.u32(!n.link.empty() ? nf4lnk : dir ? nf4dir : nf4reg); break;
            case fa_fh_expire_type:  v.u32(0); break;   // FH4_PERSISTENT
            case fa_change:          v.u64(change); break;
            case fa_size:            v.u64(dir ? 4096 : n.size); break;
            case fa_link_support:    v.boolean(false); break;
            case fa_symlink_support: v.boolean(true); break;
            case fa_named_attr:      v.boolean(false); break;
            case fa_fsid:            v.u64(fsid); v.u64(0); break;
            case fa_unique_handles:  v.boolean(true); break;
            case fa_lease_time:      v.u32(m_cfg.lease_secs); break;
            case fa_rdattr_error:    v.u32(ok); break;
            case fa_acl:             v.raw(x->aces); break;
            case fa_aclsupport:      v.u32(1); break;   // ACL4_SUPPORT_ALLOW_ACL
            case fa_archive:         v.boolean(!n.has_attrs || (n.attrs & 0x20)); break;
            case fa_hidden:          v.boolean(n.has_attrs && (n.attrs & 0x2)); break;
            case fa_system:          v.boolean(n.has_attrs && (n.attrs & 0x4)); break;
            case fa_time_create:     put_kept_time(v, n, fs::time_created, n.created_ft, mtime); break;
            case fa_quota_avail_hard:
            case fa_quota_avail_soft: v.u64(x && x->space && x->total ? x->free : (1ull << 40)); break;
            case fa_quota_used:      v.u64(x && x->space && x->total ? x->total - std::min(x->free, x->total) : 0); break;
            case fa_cansettime:      v.boolean(true); break;
            case fa_case_insensitive: v.boolean(!f.pseudo_root && !f.share.case_sensitive); break;
            case fa_case_preserving: v.boolean(true); break;
            case fa_chown_restricted: v.boolean(true); break;
            case fa_filehandle:      v.opaque(encode_fh(f)); break;
            case fa_fileid:          v.u64(fileid); break;
            case fa_files_avail:
            case fa_files_free:
            case fa_files_total:     v.u64(1ull << 32); break;
            case fa_homogeneous:     v.boolean(true); break;
            case fa_maxfilesize:     v.u64(5ull << 40); break;
            case fa_maxlink:         v.u32(1); break;
            case fa_maxname:         v.u32(255); break;
            case fa_maxread:
            case fa_maxwrite:        v.u64(max_io); break;
            case fa_mode:            v.u32(mode); break;
            case fa_no_trunc:        v.boolean(true); break;
            case fa_numlinks:        v.u32(dir ? 2 : 1); break;
            case fa_owner:           v.opaque(std::to_string(show_uid)); break;
            case fa_owner_group:     v.opaque(std::to_string(show_gid)); break;
            case fa_rawdev:          v.u32(0); v.u32(0); break;
            case fa_space_avail:
            case fa_space_free:      v.u64(x && x->space && x->total ? x->free : (1ull << 40)); break;
            case fa_space_total:     v.u64(x && x->space && x->total ? x->total : (1ull << 40)); break;
            case fa_space_used:      v.u64(dir ? 4096 : (n.size + 4095) & ~uint64_t{4095}); break;
            case fa_time_access:     put_kept_time(v, n, fs::time_accessed, n.accessed_ft, mtime); break;
            case fa_time_delta:      v.u64(0); v.u32(1000000); break;
            case fa_time_metadata:   put_kept_time(v, n, fs::time_changed, n.changed_ft, mtime); break;
            case fa_time_modify:     put_time(v, mtime, n.mtime_sub_ns); break;
            case fa_mounted_on_fileid: v.u64(fileid); break;
            case fa_clone_blksize:   v.u32(4096); break;
            case fa_xattr_support:   v.boolean(true); break;
            case fa_suppattr_exclcreat:
            {
                std::vector<uint32_t> ex;
                set(ex, fa_size);
                set(ex, fa_mode);
                put_bitmap(v, ex);
                break;
            }
            default: break;
        }
    }
    xdr::writer w;
    put_bitmap(w, got);
    w.opaque(v.out());
    return w.take();
}

void connection::with_attrs(const std::shared_ptr<compound>& c, const fh& f, std::vector<uint32_t> want,
                            std::function<void(uint32_t, std::string)> cb)
{
    if (f.pseudo_root)
    {
        fs::node n;
        n.err = fs::fs_err::ok;
        n.directory = true;
        cb(ok, attrs(f, n, want, 0, 0, 1));
        return;
    }
    auto alive = m_alive;
    // The share's space and the rights, fetched only for an ask that names what needs them.
    const bool want_space = has(want, fa_space_avail) || has(want, fa_space_free) || has(want, fa_space_total) ||
                            has(want, fa_quota_avail_hard) || has(want, fa_quota_avail_soft) || has(want, fa_quota_used);
    const bool want_acl = has(want, fa_acl);
    if (want_space || want_acl)
    {
        auto x = std::make_shared<attr_extras>();
        const fh f2 = f;
        const auto then = [this, alive, c, f2, want, cb, x]()
        {
            m_store.stat(who_for(f2.share), f2.share, f2.key, [this, alive, c, f2, want, cb, x](fs::node n)
            {
                if (!*alive)
                    return;
                if (n.err != fs::fs_err::ok)
                {
                    cb(status_of(n.err), {});
                    return;
                }
                const auto give = [this, c, f2, n, want, cb, x](uint64_t ch)
                {
                    cb(ok, attrs(f2, n, want, c->uid, c->gid, ch, x.get()));
                };
                if (f2.directory)
                    m_store.folder_change(who_for(f2.share), f2.share, f2.key, [alive, give](uint64_t ch)
                    {
                        if (*alive)
                            give(ch);
                    });
                else
                    give(change_of(n));
            });
        };
        const auto with_acl = [this, alive, f2, want_acl, x, then]()
        {
            if (!want_acl)
            {
                then();
                return;
            }
            m_store.rights(who_for(f2.share), f2.share, f2.key, [this, alive, f2, x, then](fs::fs_err e, fs::rights_view v)
            {
                if (!*alive)
                    return;
                if (e == fs::fs_err::ok)
                {
                    x->acl = true;
                    x->aces = aces_of(v, f2.directory);
                }
                then();
            });
        };
        if (!want_space)
        {
            with_acl();
            return;
        }
        m_store.space(who_for(f.share), f.share, [alive, x, with_acl](uint64_t total, uint64_t free)
        {
            if (!*alive)
                return;
            x->space = true;
            x->total = total;
            x->free = free;
            with_acl();
        });
        return;
    }
    m_store.stat(who_for(f.share), f.share, f.key, [this, alive, c, f, want, cb](fs::node n)
    {
        if (!*alive)
            return;
        if (n.err != fs::fs_err::ok)
        {
            cb(status_of(n.err), {});
            return;
        }
        // A file's change: its time and size; a folder's: the folder's change count (fs_notify).
        if (f.directory)
        {
            m_store.folder_change(who_for(f.share), f.share, f.key, [this, alive, c, f, n, want, cb](uint64_t ch)
            {
                if (*alive)
                    cb(ok, attrs(f, n, want, c->uid, c->gid, ch));
            });
            return;
        }
        uint64_t ch = change_of(n);
        // While this client's delegation of the file is being recalled: the change it was granted with (deleg_change).
        if (!m_st.recalled_at.empty() && m_st.recalled_at.count(f.share.name + '\0' + f.key))
            if (const auto ss = m_st.sessions.find(c->session); ss != m_st.sessions.end())
                for (const auto& [o, st] : m_st.states)
                    if (st.deleg && st.recalled_ms && !st.revoked && st.deleg_change && st.client == ss->second.client &&
                        st.key == f.key && st.share.name == f.share.name)
                    {
                        ch = st.deleg_change;
                        break;
                    }
        cb(ok, attrs(f, n, want, c->uid, c->gid, ch));
    });
}

void connection::do_getattr(const std::shared_ptr<compound>& c)
{
    std::vector<uint32_t> want = read_bitmap(c->args);
    if (!c->args.ok())
    {
        done(c, op_getattr, badxdr);
        return;
    }
    if (!c->has_cur)
    {
        done(c, op_getattr, nofilehandle);
        return;
    }
    with_attrs(c, c->cur, std::move(want), [this, c](uint32_t st, std::string enc)
    {
        done(c, op_getattr, st, enc);
    });
}

void connection::do_verify(const std::shared_ptr<compound>& c, bool want_same)
{
    const uint32_t opnum = want_same ? op_verify : op_nverify;
    std::vector<uint32_t> want = read_bitmap(c->args);
    const std::string vals(c->args.opaque(64 * 1024));
    if (!c->args.ok())
    {
        done(c, opnum, badxdr);
        return;
    }
    if (!c->has_cur)
    {
        done(c, opnum, nofilehandle);
        return;
    }
    // Every attribute asked must be one given, and none only written (RFC 8881 18.31.3); rdattr_error is refused.
    const auto& sup = supported(m_minor);
    for (uint32_t a = 0; a < 32 * want.size(); ++a)
        if (has(want, a) && (!has(sup, a) || a == fa_rdattr_error))
        {
            done(c, opnum, a == fa_rdattr_error ? inval : attrnotsupp);
            return;
        }
    xdr::writer theirs;
    put_bitmap(theirs, want);
    theirs.opaque(vals);
    with_attrs(c, c->cur, std::move(want), [this, c, opnum, want_same, theirs = theirs.take()](uint32_t st, std::string enc)
    {
        if (st != ok)
        {
            done(c, opnum, st);
            return;
        }
        const bool equal = enc == theirs;
        done(c, opnum, equal == want_same ? ok : want_same ? not_same : same_status());
    });
}

void connection::do_access(const std::shared_ptr<compound>& c)
{
    const uint32_t asked = c->args.u32();
    if (!c->has_cur)
    {
        done(c, op_access, nofilehandle);
        return;
    }
    const bool ro = c->cur.pseudo_root || c->cur.share.read_only;
    uint32_t known = access_read | access_lookup | access_modify | access_extend | access_delete | access_execute;
    uint32_t allowed = access_read | access_lookup | access_execute;
    if (!ro)
        allowed |= access_modify | access_extend | access_delete;
    // In 4.2 a client asks for the xattr bits before it reads or sets one, and refuses where they are not given.
    if (c->minor >= 2)
    {
        known |= access_xaread | access_xawrite | access_xalist;
        allowed |= access_xaread | access_xalist | (ro ? 0 : access_xawrite);
    }
    xdr::writer w;
    w.u32(asked & known);
    w.u32(asked & allowed);
    done(c, op_access, ok, w.out());
}

void connection::do_readdir(const std::shared_ptr<compound>& c)
{
    xdr::reader& r = c->args;
    const uint64_t cookie = r.u64();
    r.fixed(8);   // cookie verifier
    const uint32_t dircount = r.u32();
    const uint32_t maxcount = r.u32();
    const std::vector<uint32_t> want = read_bitmap(r);
    (void)dircount;
    if (!r.ok())
    {
        done(c, op_readdir, badxdr);
        return;
    }
    if (!c->has_cur)
    {
        done(c, op_readdir, nofilehandle);
        return;
    }
    if (!c->cur.directory)
    {
        done(c, op_readdir, notdir);
        return;
    }
    const uint32_t room = std::clamp<uint32_t>(maxcount, 512, max_io);
    const auto cookie_of = [](std::string_view name)
    {
        // FNV-1a over the name, 63 bits, past the three a client may not be given (RFC 8881 16.24.4).
        uint64_t h = 1469598103934665603ull;
        for (const char ch : name)
            h = (h ^ static_cast<uint8_t>(ch)) * 1099511628211ull;
        h &= 0x7FFFFFFFFFFFFFFFull;
        return h < 3 ? h + 3 : h;
    };
    const auto sorted = [](std::vector<dir_item>& items)
    {
        std::sort(items.begin(), items.end(), [](const dir_item& x, const dir_item& y)
        {
            return x.cookie != y.cookie ? x.cookie < y.cookie : x.name < y.name;
        });
    };
    if (c->cur.pseudo_root)
    {
        dir_list d;
        for (const fs::share& s : my_shares())
        {
            dir_item it;
            it.cookie = cookie_of(s.name);
            it.name = s.name;
            it.f.share = s;
            it.f.directory = true;
            it.f.key = s.prefix;
            it.n.err = fs::fs_err::ok;
            it.n.directory = true;
            d.items.push_back(std::move(it));
        }
        sorted(d.items);
        readdir_emit(c, d, cookie, want, room);
        return;
    }
    const fh dir = c->cur;
    auto alive = m_alive;
    // The folder's change value says whether a listing kept is still it; a backing that keeps none says 0, and a
    // listing is then kept two seconds.
    m_store.folder_change(who_for(dir.share), dir.share, dir.key,
                          [this, alive, c, dir, cookie, want, room, cookie_of, sorted](uint64_t change)
    {
        if (!*alive)
            return;
        const int64_t now = socketley::wall::now_ms();
        for (const auto& d : m_dirs)
            if (d->share == dir.share.name && d->key == dir.key &&
                (change ? d->change == change : now - d->at_ms < 2000))
            {
                readdir_emit(c, *d, cookie, want, room);
                return;
            }
        auto d = std::make_shared<dir_list>();
        d->share = dir.share.name;
        d->key = dir.key;
        d->change = change;
        d->at_ms = now;
        // The whole folder a page at a time, at most a million names.
        auto page = std::make_shared<std::function<void(std::string)>>();
        std::weak_ptr<std::function<void(std::string)>> weak = page;
        *page = [this, alive, c, dir, d, cookie, want, room, cookie_of, sorted, weak](std::string cursor)
        {
            auto self = weak.lock();
            if (!self)
                return;
            m_store.list(who_for(dir.share), dir.share, dir.key, cursor, 1000,
                         [this, alive, c, dir, d, cookie, want, room, cookie_of, sorted, self](
                             fs::fs_err e, std::vector<fs::entry> entries, std::string next)
            {
                if (!*alive)
                    return;
                if (e != fs::fs_err::ok)
                {
                    done(c, op_readdir, status_of(e));
                    return;
                }
                for (fs::entry& x : entries)
                {
                    if (x.name.empty())
                        continue;
                    dir_item it;
                    it.cookie = cookie_of(x.name);
                    it.f.share = dir.share;
                    it.f.directory = x.n.directory;
                    it.f.key = dir.key + x.name + (x.n.directory ? "/" : "");
                    it.f.file_id = x.n.file_id;
                    it.f.generation = x.n.generation;
                    it.name = std::move(x.name);
                    it.n = std::move(x.n);
                    d->items.push_back(std::move(it));
                }
                if (!next.empty() && d->items.size() < 1000000)
                {
                    (*self)(next);
                    return;
                }
                sorted(d->items);
                if (m_dirs.size() >= 4)
                    m_dirs.erase(m_dirs.begin());
                m_dirs.push_back(d);
                readdir_emit(c, *d, cookie, want, room);
            });
        };
        (*page)({});
    });
}

void connection::readdir_emit(const std::shared_ptr<compound>& c, const dir_list& d, uint64_t cookie,
                              const std::vector<uint32_t>& want, uint32_t room)
{
    // From the first name after the cookie; the verifier is none (zeros), as every cookie stays good.
    xdr::writer w;
    w.fixed(std::string(8, '\0'));
    auto at = std::upper_bound(d.items.begin(), d.items.end(), cookie,
                               [](uint64_t ck, const dir_item& it) { return ck < it.cookie; });
    bool full = false;
    for (; at != d.items.end(); ++at)
    {
        xdr::writer e;
        e.boolean(true);
        e.u64(at->cookie);
        e.opaque(at->name);
        e.raw(attrs(at->f, at->n, want, c->uid, c->gid, change_of(at->n)));
        if (w.size() + e.size() + 16 > room)
        {
            full = true;
            break;
        }
        w.raw(e.out());
    }
    if (full && w.size() <= 8)
    {
        done(c, op_readdir, toosmall);
        return;
    }
    w.boolean(false);
    w.boolean(!full);
    done(c, op_readdir, ok, w.out());
}

// ─── Opens, reads and writes ────────────────────────────────────────────────

bool connection::revoke_expired(const fs::share& share, const std::string& key, uint64_t asker,
                                std::function<void()> then)
{
    const int64_t now = socketley::wall::now_ms();
    const int64_t lease = static_cast<int64_t>(m_cfg.lease_secs) * 1000;
    std::set<uint64_t> gone;
    for (const auto& [other, st] : m_st.states)
    {
        if (st.client == asker || st.key != key || st.share.name != share.name)
            continue;
        const auto cl = m_st.clients.find(st.client);
        if (cl != m_st.clients.end() && now - cl->second.renewed_ms > lease)
            gone.insert(st.client);
    }
    if (gone.empty())
        return false;
    auto left = std::make_shared<size_t>(gone.size());
    for (const uint64_t id : gone)
        m_st.drop(id, [left, then]()
        {
            if (--*left == 0)
                then();
        });
    return true;
}

std::string connection::principal_key(const compound& c) const
{
    if (c.gss || !principal().empty())
        return "gss:" + principal();
    return "sys:" + std::to_string(c.uid) + ":" + std::to_string(c.gid);
}

bool connection::take_stateid(compound& c, std::string& sid)
{
    sid.assign(c.args.fixed(16));
    if (sid.size() != 16 || bytes::load_be32(sid.data()) != 1 || sid.compare(4, 12, zero12) != 0)
        return true;
    if (!c.has_cur || c.cur.sid.empty())
        return false;
    sid = c.cur.sid;
    return true;
}

state_table::open_state* connection::state_of(std::string_view stateid)
{
    if (stateid.size() != 16)
        return nullptr;
    const std::string other(stateid.substr(4));
    if (other == zero12 || other == ones12)
        return nullptr;
    const auto it = m_st.states.find(other);
    if (it == m_st.states.end())
        return nullptr;
    // A delegation's stateid reads and writes through its client's open of the file (RFC 8881 9.1.4.3).
    if (it->second.deleg)
    {
        for (auto& [o, st] : m_st.states)
            if (!st.deleg && st.lock_of.empty() && st.client == it->second.client && st.key == it->second.key &&
                st.share.name == it->second.share.name)
                return &st;
        return nullptr;
    }
    // A lock's stateid reads and writes through its open.
    if (!it->second.lock_of.empty())
    {
        const auto o = m_st.states.find(it->second.lock_of);
        return o == m_st.states.end() ? nullptr : &o->second;
    }
    return &it->second;
}

std::string connection::new_stateid(state_table::open_state s, uint32_t& seqid, std::string& other)
{
    other = random_bytes(12);
    seqid = s.seqid;
    m_st.states.emplace(other, std::move(s));
    xdr::writer w;
    w.u32(seqid);
    w.fixed(other);
    return w.take();
}

void connection::do_open(const std::shared_ptr<compound>& c)
{
    xdr::reader& r = c->args;
    r.u32();   // seqid (ignored in 4.1)
    const uint32_t asked_access = r.u32();
    const uint32_t share_access = asked_access & share_access_both;
    const uint32_t want = asked_access & share_access_want_deleg_mask;
    const uint32_t share_deny = r.u32() & 3;
    r.u64();   // the owner's client id: the session's, which is taken instead
    const std::string open_owner(r.opaque(1024));
    const uint32_t opentype = r.u32();
    uint32_t mode = createmode_unchecked;
    bool create = false;
    if (opentype == 1)
    {
        create = true;
        mode = r.u32();
        if (mode == createmode_unchecked || mode == createmode_guarded)
        {
            read_bitmap(r);
            r.opaque(64 * 1024);
        }
        else if (mode == createmode_exclusive)
            r.fixed(8);
        else if (mode == createmode_exclusive4_1)
        {
            r.fixed(8);
            read_bitmap(r);
            r.opaque(64 * 1024);
        }
    }
    const uint32_t claim = r.u32();
    std::string name;
    if (claim == claim_null)
        name.assign(r.opaque(255));
    else if (claim == claim_previous)
        r.u32();   // the delegation it had: none is given here
    else if (claim != claim_fh)
    {
        done(c, op_open, notsupp);
        return;
    }
    // In the grace period only a client written down before the start opens, and only by reclaiming (RFC 8881 9.11).
    {
        const int64_t now = socketley::wall::now_ms();
        const auto s = m_st.sessions.find(c->session);
        const auto cl = s == m_st.sessions.end() ? m_st.clients.end() : m_st.clients.find(s->second.client);
        const bool may_reclaim = cl != m_st.clients.end() && !cl->second.reclaim_done &&
                                 m_st.reclaimable.count(cl->second.owner);
        if (claim == claim_previous && !m_st.in_grace(now))
        {
            done(c, op_open, no_grace);
            return;
        }
        if (claim == claim_previous && !may_reclaim)
        {
            done(c, op_open, reclaim_bad);
            return;
        }
        if (claim != claim_previous && m_st.in_grace(now))
        {
            done(c, op_open, grace);
            return;
        }
    }
    if (!r.ok())
    {
        done(c, op_open, badxdr);
        return;
    }
    if (!c->has_cur)
    {
        done(c, op_open, nofilehandle);
        return;
    }
    if (c->cur.pseudo_root)
    {
        done(c, op_open, claim != claim_null ? isdir : rofs);
        return;
    }
    fh target = c->cur;
    std::string key = target.key;
    if (claim == claim_null)
    {
        if (!target.directory)
        {
            done(c, op_open, notdir);
            return;
        }
        if (fs::path_to_key(name, '/', target.key, false, key) != fs::fs_err::ok)
        {
            done(c, op_open, badname);
            return;
        }
    }
    else if (target.directory)
    {
        done(c, op_open, isdir);
        return;
    }
    if ((share_access & share_access_write || create) && target.share.read_only)
    {
        done(c, op_open, rofs);
        return;
    }
    const fs::share share = target.share;
    const fs::who who = who_for(share);
    const auto sess = m_st.sessions.find(c->session);
    const uint64_t owner_client = sess == m_st.sessions.end() ? 0 : sess->second.client;
    auto alive = m_alive;
    // What the file is, then made where asked, then opened in the open table as SMB's opens are.
    stat_folded(m_store, who, share, key, [this, alive, c, share, who, create, mode, share_access, want, share_deny,
                                           owner_client, open_owner](std::string key, fs::node n)
    {
        if (!*alive)
            return;
        const bool exists = n.err == fs::fs_err::ok;
        if (n.err != fs::fs_err::ok && n.err != fs::fs_err::not_found)
        {
            done(c, op_open, status_of(n.err));
            return;
        }
        if (exists && n.directory)
        {
            done(c, op_open, isdir);
            return;
        }
        if (!exists && !create)
        {
            done(c, op_open, noent);
            return;
        }
        if (exists && create && (mode == createmode_guarded || mode == createmode_exclusive || mode == createmode_exclusive4_1))
        {
            done(c, op_open, exist);
            return;
        }
        // `made`: the staging a create made the file with, which the open keeps so its CLOSE commits it (and syncs).
        // `retried`: asked again after the expired clients in its way were let go (revoke_expired), once.
        auto opened = std::make_shared<std::function<void(fs::node, std::shared_ptr<fs::staging>, bool)>>();
        *opened = [this, alive, c, share, who, key, share_access, want, share_deny, owner_client, open_owner,
                   self = std::weak_ptr(opened)](fs::node node, std::shared_ptr<fs::staging> made, bool retried)
        {
            // Another client's delegation in the way: recalled, and this OPEN asked again (DELAY) until it is
            // returned or revoked.
            if (!made && deleg_in_way(share, key, owner_client, share_access & share_access_write))
            {
                done(c, op_open, delay);
                return;
            }
            fs::open_ask ask;
            ask.uses = ((share_access & share_access_read) ? fs::use_read : 0) |
                       ((share_access & share_access_write) ? fs::use_write : 0);
            ask.shares = fs::use_all & ~(((share_deny & 1) ? fs::use_read : 0) | ((share_deny & 2) ? fs::use_write : 0));
            ask.may_wait = false;
            m_store.open(who, share, key, ask, [this, alive, c, share, key, share_access, want, share_deny, owner_client,
                                                open_owner, node, made, retried, again = self.lock()](
                                                   fs::fs_err e, std::shared_ptr<fs::handle> h, fs::open_got)
            {
                if (!*alive)
                    return;
                // An open of a client whose lease ran out is in the way: its state let go, and this OPEN asked again.
                if (e == fs::fs_err::sharing && !retried && again &&
                    revoke_expired(share, key, owner_client, [alive, again, node, made]()
                    {
                        if (*alive)
                            (*again)(node, made, true);
                    }))
                    return;
                if (e != fs::fs_err::ok)
                {
                    done(c, op_open, e == fs::fs_err::sharing ? share_denied : status_of(e));
                    return;
                }
                fh f;
                f.share = share;
                f.key = key;
                f.file_id = node.file_id ? node.file_id : fs::default_file_id(share.bucket, key);
                f.generation = node.generation;
                // The owner's open of this file already there: the same stateid, its seqid one on, what it may do and
                // deny the sum of both (RFC 8881 18.16.3). A client keeps one state per owner and file, and one
                // given beside it is a state it does not know it holds, which its CLOSE never ends.
                for (auto& [other, st] : m_st.states)
                {
                    if (!st.lock_of.empty() || st.deleg || st.client != owner_client || st.owner != open_owner ||
                        st.share.name != share.name || st.key != key)
                        continue;
                    if (share_access & share_access_write)
                        h->written();
                    // The handle that may write is the one kept: it is the one the open's writes went through.
                    if ((share_access & share_access_write) && !st.write)
                        std::swap(st.handle, h);
                    if (h)
                        h->closing([](bool, bool) {});
                    if (share_access & share_access_write)
                        commit_when_asked(other);
                    st.write = st.write || (share_access & share_access_write);
                    st.access |= share_access;
                    st.deny |= share_deny;
                    ++st.seqid;
                    c->cur = f;
                    c->has_cur = true;
                    xdr::writer w;
                    w.u32(st.seqid);
                    w.fixed(other);
                    w.boolean(false);
                    w.u64(0);
                    w.u64(1);
                    w.u32(open4_result_locktype_posix);
                    w.u32(0);
                    w.u32(0);   // OPEN_DELEGATE_NONE: an upgrade is given none of its own
                    done(c, op_open, ok, w.out());
                    return;
                }
                if (m_st.states.size() >= state_table::max_states)
                {
                    done(c, op_open, delay);
                    return;
                }
                state_table::open_state s;
                s.client = owner_client;
                s.owner = open_owner;
                s.share = share;
                s.key = key;
                s.file_id = f.file_id;
                s.write = share_access & share_access_write;
                s.access = share_access;
                s.deny = share_deny;
                // An open to write ends what other clients cache of the file, a read delegation's lease too (RFC 8881
                // 10.4.1: a conflicting OPEN recalls it), where SMB's table breaks reads only at the first write.
                if (share_access & share_access_write)
                    h->written();
                s.handle = std::move(h);
                s.staging = made;
                s.dirty = made != nullptr;
                uint32_t seqid = 0;
                std::string other;
                const std::string sid = new_stateid(std::move(s), seqid, other);
                if (share_access & share_access_write)
                    commit_when_asked(other);
                c->cur = f;
                c->has_cur = true;
                const std::string fhb = encode_fh(f);
                delegate(c, share, key, fhb, share_access & share_access_write, want, [this, c, sid](std::string deleg)
                {
                    xdr::writer w;
                    w.raw(sid);
                    // change_info: not atomic, before and after unknown to the client alike.
                    w.boolean(false);
                    w.u64(0);
                    w.u64(1);
                    w.u32(open4_result_locktype_posix);
                    w.u32(0);   // attrset bitmap: none
                    w.raw(deleg);
                    done(c, op_open, ok, w.out());
                });
            });
        };
        if (exists)
        {
            (*opened)(n, nullptr, false);
            return;
        }
        // Made empty and made visible at once, so a lookup by its name finds it before any WRITE: nothing synced, as
        // the CLOSE's commit syncs the file and its folder (commit_visible).
        m_store.stage(who, share, key, false, [this, alive, c, who, share, key, opened](fs::fs_err e,
                                                                                     std::shared_ptr<fs::staging> st)
        {
            if (!*alive)
                return;
            if (e != fs::fs_err::ok || !st)
            {
                done(c, op_open, status_of(e != fs::fs_err::ok ? e : fs::fs_err::io));
                return;
            }
            st->commit_visible([this, alive, c, who, share, key, opened, st](fs::fs_err ce)
            {
                if (!*alive)
                    return;
                if (ce != fs::fs_err::ok)
                {
                    done(c, op_open, status_of(ce));
                    return;
                }
                m_store.stat(who, share, key, [alive, opened, st](fs::node n2)
                {
                    if (*alive)
                        (*opened)(n2, st, false);
                });
            });
        });
    });
}

void connection::do_close(const std::shared_ptr<compound>& c)
{
    c->args.u32();
    std::string sid;
    const bool sid_known = take_stateid(*c, sid);
    if (!c->args.ok())
    {
        done(c, op_close, badxdr);
        return;
    }
    if (!sid_known)
    {
        done(c, op_close, bad_stateid);
        return;
    }
    const std::string other = sid.substr(4);
    const auto it = m_st.states.find(other);
    if (it == m_st.states.end() || !it->second.lock_of.empty())
    {
        done(c, op_close, bad_stateid);
        return;
    }
    auto s = std::make_shared<state_table::open_state>(std::move(it->second));
    m_st.states.erase(it);
    // Its locks go with it.
    std::erase_if(m_st.states, [&other](const auto& p) { return p.second.lock_of == other; });
    auto alive = m_alive;
    const auto closed = [this, alive, c, s]()
    {
        if (s->handle)
            s->handle->closing([](bool, bool) {});
        if (!*alive)
            return;
        xdr::writer w;
        w.u32(0);
        w.fixed(std::string(12, '\0'));
        done(c, op_close, ok, w.out());
    };
    if (s->staging && s->dirty)
        s->staging->commit([closed](fs::fs_err) { closed(); });
    else
        closed();
}

void connection::do_read(const std::shared_ptr<compound>& c)
{
    std::string sid;
    const bool sid_known = take_stateid(*c, sid);
    const uint64_t off = c->args.u64();
    const uint32_t len = std::min<uint32_t>(c->args.u32(), max_io);
    if (!c->args.ok())
    {
        done(c, op_read, badxdr);
        return;
    }
    if (!sid_known)
    {
        done(c, op_read, bad_stateid);
        return;
    }
    if (revoked(sid))
    {
        done(c, op_read, deleg_revoked);
        return;
    }
    if (!c->has_cur)
    {
        done(c, op_read, nofilehandle);
        return;
    }
    if (c->cur.directory)
    {
        done(c, op_read, isdir);
        return;
    }
    state_table::open_state* s = state_of(sid);
    auto alive = m_alive;
    // A large READ that ends its COMPOUND, of an open whose bytes are a plain file's and not being written, goes from
    // the file by sendfile: its bytes never pass through memory here. Not under RPCSEC_GSS, whose reply is signed or
    // sealed whole, its verifier a MIC: such a READ is answered from memory.
    if (m_send_file && !c->gss && c->ops_left == 0 && !c->cache_this && len >= (64u << 10) && s && s->handle &&
        !(s->staging && !s->staging->settled()))
    {
        const std::shared_ptr<fs::handle> h = s->handle;
        h->file_pieces(off, len, [this, alive, c, off, len, h](fs::fs_err e, std::vector<fs::file_piece> p)
        {
            if (!*alive)
            {
                for (const fs::file_piece& x : p)
                    if (x.fd >= 0)
                        ::close(x.fd);
                return;
            }
            uint64_t got = 0;
            for (const fs::file_piece& x : p)
                got += x.len;
            if (e == fs::fs_err::ok && read_from_file(c, p, got < len ? 0 : 1, off))
                return;
            for (const fs::file_piece& x : p)
                if (x.fd >= 0)
                    ::close(x.fd);
            // Into memory, as any READ.
            auto buf = std::make_shared<std::string>(len, '\0');
            h->read_into(off, len, buf->data(), [this, alive, c, buf, len](fs::fs_err re, uint32_t n)
            {
                if (!*alive)
                    return;
                if (re != fs::fs_err::ok)
                {
                    done(c, op_read, status_of(re));
                    return;
                }
                xdr::writer w;
                w.boolean(n < len);
                w.opaque(std::string_view(*buf).substr(0, n));
                done(c, op_read, ok, w.out());
            });
        });
        return;
    }
    auto buf = std::make_shared<std::string>(len, '\0');
    const auto give = [this, alive, c, buf, len](fs::fs_err e, uint32_t got, bool eof)
    {
        if (!*alive)
            return;
        if (e != fs::fs_err::ok)
        {
            done(c, op_read, status_of(e));
            return;
        }
        xdr::writer w;
        w.boolean(eof || got < len);
        w.opaque(std::string_view(*buf).substr(0, got));
        done(c, op_read, ok, w.out());
    };
    // Through its open's staging when it writes, so a client reads what it wrote; else the object.
    if (s && s->staging)
    {
        const uint64_t size = s->staging->size();
        s->staging->read_into(off, len, buf->data(), [give, off, size](fs::fs_err e, uint32_t got)
        {
            give(e, got, off + got >= size);
        });
        return;
    }
    const fh f = c->cur;
    m_store.read_into(who_for(f.share), f.share, f.key, off, len, buf->data(), [give](fs::fs_err e, uint32_t got)
    {
        give(e, got, false);
    });
}

bool connection::read_from_file(const std::shared_ptr<compound>& c, std::vector<fs::file_piece>& pieces,
                                uint64_t more, uint64_t)
{
    uint64_t n = 0;
    for (const fs::file_piece& p : pieces)
        n += p.len;
    // A file out of the page cache would hold the loop on the disk under sendfile: such a READ reads through the ring.
    for (const fs::file_piece& p : pieces)
        if (p.fd >= 0 && file_send::cold(p.fd, p.from, p.len))
            return false;
    // The COMPOUND's reply up to READ's data, whose length it says; then the bytes; then their padding.
    xdr::writer res;
    res.u32(op_read);
    res.u32(ok);
    res.boolean(more == 0);   // eof: fewer bytes than asked
    res.u32(static_cast<uint32_t>(n));
    xdr::writer body;
    body.u32(ok);
    body.opaque(c->tag);
    body.u32(c->ops_done + 1);
    body.raw(c->out.out());
    body.raw(res.out());
    std::string rpc = oncrpc::accepted(c->xid, oncrpc::accept_success, body.out());
    const std::string tail((4 - n % 4) % 4, '\0');
    std::string head;
    bytes::append_be32(head, 0x80000000u | static_cast<uint32_t>(rpc.size() + n + tail.size()));
    head += rpc;
    if (!m_send_file(std::move(head), std::move(pieces), tail))
        return false;
    // The slot keeps no copy of bytes that went from a file: a retry of it is told so.
    if (c->sequenced)
        if (const auto s = m_st.sessions.find(c->session); s != m_st.sessions.end() && c->slot < s->second.slots.size())
        {
            state_table::slot& sl = s->second.slots[c->slot];
            sl.replied = true;
            sl.uncached = true;
            sl.reply.clear();
        }
    c->answered = true;
    record_done();
    return true;
}

void connection::do_write(const std::shared_ptr<compound>& c)
{
    std::string sid;
    const bool sid_known = take_stateid(*c, sid);
    const uint64_t off = c->args.u64();
    const uint32_t stable = c->args.u32();
    const std::string_view data = c->args.opaque(max_io);
    if (!c->args.ok())
    {
        done(c, op_write, badxdr);
        return;
    }
    if (!sid_known)
    {
        done(c, op_write, bad_stateid);
        return;
    }
    if (revoked(sid))
    {
        done(c, op_write, deleg_revoked);
        return;
    }
    state_table::open_state* s = state_of(sid);
    const bool special = !s && special_stateid(sid);
    if (!s && !special)
    {
        done(c, op_write, bad_stateid);
        return;
    }
    if (s && !s->write)
    {
        done(c, op_write, openmode);
        return;
    }
    // Nothing past the largest object the store keeps, nor an offset that wraps with the length, as SMB's WRITE: a
    // sparse file of 8 EiB would be hashed whole at its commit.
    if (const uint64_t max = m_store.max_file_bytes(); off > max || data.size() > max - off)
    {
        done(c, op_write, fbig);
        return;
    }
    if (special)
    {
        // The bytes are the record's, which the compound keeps until it is answered.
        special_io(c, op_write, off, data.size(), [c, off, data](const std::shared_ptr<fs::staging>& st,
                                                                  std::function<void(fs::fs_err)> then)
        {
            std::shared_ptr<const void> keep = c;
            st->write_kept(off, data, keep, std::move(then));
        }, [this, c, n = data.size()]()
        {
            xdr::writer w;
            w.u32(static_cast<uint32_t>(n));
            w.u32(file_sync4);
            w.fixed(m_cfg.write_verifier);
            done(c, op_write, ok, w.out());
        });
        return;
    }
    const std::string other = sid.substr(4);
    auto alive = m_alive;
    // The bytes are the record's, which the compound keeps until it is answered.
    const auto write = [this, alive, c, other, off, stable, data]()
    {
        state_table::open_state* st = state_of(std::string(4, '\0') + other);
        if (!st || !st->staging)
        {
            done(c, op_write, bad_stateid);
            return;
        }
        st->dirty = true;
        if (st->handle)
            st->handle->written();
        std::shared_ptr<const void> keep = c;
        st->staging->write_kept(off, data, keep, [this, alive, c, other, stable, n = data.size()](fs::fs_err e)
        {
            if (!*alive)
                return;
            if (e != fs::fs_err::ok)
            {
                done(c, op_write, status_of(e));
                return;
            }
            const auto answer = [this, c, n](uint32_t committed)
            {
                xdr::writer w;
                w.u32(static_cast<uint32_t>(n));
                w.u32(committed);
                w.fixed(m_cfg.write_verifier);
                done(c, op_write, ok, w.out());
            };
            // FILE_SYNC and DATA_SYNC are durable before the answer, UNSTABLE by COMMIT or CLOSE: durable, which is all
            // they promise, with the version (its digest) made at CLOSE, or first for any other reader of the key.
            state_table::open_state* st2 = state_of(std::string(4, '\0') + other);
            // Still dirty: the CLOSE makes the version.
            if (stable != unstable4 && st2 && st2->staging)
            {
                st2->staging->make_durable([this, alive, answer, st = st2->staging](fs::fs_err ce)
                {
                    if (!*alive)
                        return;
                    // Not committed, the bytes are still the open's to commit: its COMMIT or CLOSE tries again.
                    if (ce != fs::fs_err::ok)
                        redirty(st);
                    answer(ce == fs::fs_err::ok ? file_sync4 : unstable4);
                });
                return;
            }
            answer(unstable4);
        });
    };
    if (s->staging)
    {
        write();
        return;
    }
    m_store.stage(who_for(s->share), s->share, s->key, true, [this, alive, c, other, write](
                                                                    fs::fs_err e, std::shared_ptr<fs::staging> st)
    {
        if (!*alive)
            return;
        if (e != fs::fs_err::ok || !st)
        {
            done(c, op_write, status_of(e != fs::fs_err::ok ? e : fs::fs_err::io));
            return;
        }
        // On the open the stateid writes through: a lock's or a delegation's is not the one write() finds. One a
        // WRITE beside this one attached first is kept.
        if (state_table::open_state* o = state_of(std::string(4, '\0') + other); o && !o->staging)
            o->staging = std::move(st);
        write();
    });
}

void connection::commit_when_asked(const std::string& other)
{
    const auto it = m_st.states.find(other);
    if (it == m_st.states.end() || !it->second.handle)
        return;
    // Another client's open of the file -- a SMB one, or NFS on another shard -- asks that what this open wrote be
    // committed before it is answered, so it reads those writes: the staging committed, as COMMIT does. Its WRITEs
    // broke the other's lease already; a commit breaks none, so without this the other reads, and caches under the
    // lease it is given anew, the bytes before them.
    auto alive = m_alive;
    it->second.handle->on_flush([this, alive, other](std::function<void()> done)
    {
        if (!*alive)
        {
            done();
            return;
        }
        const auto s = m_st.states.find(other);
        if (s == m_st.states.end() || !s->second.staging || !s->second.dirty)
        {
            done();
            return;
        }
        s->second.dirty = false;
        s->second.staging->commit([done](fs::fs_err) { done(); });
    });
}

void connection::do_commit(const std::shared_ptr<compound>& c)
{
    c->args.u64();
    c->args.u32();
    if (!c->has_cur)
    {
        done(c, op_commit, nofilehandle);
        return;
    }
    // Every open of this file that wrote, committed.
    std::vector<std::shared_ptr<fs::staging>> todo;
    for (auto& [other, s] : m_st.states)
        // Left dirty: what COMMIT makes durable, the CLOSE makes a version of.
        if (s.lock_of.empty() && s.key == c->cur.key && s.staging && s.dirty)
            todo.push_back(s.staging);
    auto left = std::make_shared<size_t>(todo.size());
    auto failed = std::make_shared<fs::fs_err>(fs::fs_err::ok);
    auto alive = m_alive;
    const auto answer = [this, c, failed]()
    {
        // A commit the store refused (the share's quota, no space) is the client's fsync's error, not a success.
        if (*failed != fs::fs_err::ok)
        {
            done(c, op_commit, status_of(*failed));
            return;
        }
        xdr::writer w;
        w.fixed(m_cfg.write_verifier);
        done(c, op_commit, ok, w.out());
    };
    if (todo.empty())
    {
        answer();
        return;
    }
    // Durable, as COMMIT promises; the version comes at CLOSE, or first for any other reader of the key.
    for (auto& st : todo)
        st->make_durable([this, alive, left, failed, answer, st](fs::fs_err e)
        {
            if (!*alive)
                return;
            if (e != fs::fs_err::ok)
            {
                redirty(st);
                if (*failed == fs::fs_err::ok)
                    *failed = e;
            }
            if (--*left == 0)
                answer();
        });
}

void connection::redirty(const std::shared_ptr<fs::staging>& st)
{
    for (auto& [other, s] : m_st.states)
        if (s.staging == st)
            s.dirty = true;
}

// ─── Names ──────────────────────────────────────────────────────────────────

void connection::do_create(const std::shared_ptr<compound>& c)
{
    xdr::reader& r = c->args;
    const uint32_t type = r.u32();
    std::string link;
    if (type == nf4lnk)
        link.assign(r.opaque(4096));
    else if (type == nf4blk || type == nf4chr)
    {
        r.u32();
        r.u32();
    }
    const std::string name(r.opaque(255));
    read_bitmap(r);
    r.opaque(64 * 1024);
    if (!r.ok())
    {
        done(c, op_create, badxdr);
        return;
    }
    if (!c->has_cur || !c->cur.directory || c->cur.pseudo_root)
    {
        done(c, op_create, !c->has_cur ? nofilehandle : c->cur.pseudo_root ? rofs : notdir);
        return;
    }
    if (type != nf4dir && type != nf4lnk)
    {
        done(c, op_create, badtype);
        return;
    }
    if (c->cur.share.read_only)
    {
        done(c, op_create, rofs);
        return;
    }
    std::string key;
    if (fs::path_to_key(name, '/', c->cur.key, type == nf4dir, key) != fs::fs_err::ok)
    {
        done(c, op_create, badname);
        return;
    }
    const fs::share share = c->cur.share;
    const fs::who who = who_for(share);
    auto alive = m_alive;
    const auto answer = [this, c, share, key, type](fs::fs_err e)
    {
        if (e != fs::fs_err::ok)
        {
            done(c, op_create, status_of(e));
            return;
        }
        fh f;
        f.share = share;
        f.directory = type == nf4dir;
        f.key = key;
        f.file_id = fs::default_file_id(share.bucket, key);
        c->cur = f;
        xdr::writer w;
        w.boolean(false);
        w.u64(0);
        w.u64(1);
        w.u32(0);
        done(c, op_create, ok, w.out());
    };
    if (type == nf4dir)
    {
        m_store.make_folder(who, share, key, [alive, answer](fs::fs_err e)
        {
            if (*alive)
                answer(e);
        });
        return;
    }
    // A symbolic link: an empty file whose header names the target, as SMB makes one.
    m_store.stage(who, share, key, false, [this, alive, who, share, key, link, answer](fs::fs_err e,
                                                                                      std::shared_ptr<fs::staging> st)
    {
        if (!*alive)
            return;
        if (e != fs::fs_err::ok || !st)
        {
            answer(e != fs::fs_err::ok ? e : fs::fs_err::io);
            return;
        }
        st->commit([this, alive, who, share, key, link, answer, st](fs::fs_err ce)
        {
            if (!*alive)
                return;
            if (ce != fs::fs_err::ok)
            {
                answer(ce);
                return;
            }
            m_store.set_link(who, share, key, (link.starts_with("/") ? "abs:" : "rel:") + link,
                             [alive, answer](fs::fs_err le)
            {
                if (*alive)
                    answer(le);
            });
        });
    });
}

void connection::do_remove(const std::shared_ptr<compound>& c)
{
    const std::string name(c->args.opaque(255));
    if (!c->args.ok())
    {
        done(c, op_remove, badxdr);
        return;
    }
    if (!c->has_cur || !c->cur.directory || c->cur.pseudo_root)
    {
        done(c, op_remove, !c->has_cur ? nofilehandle : c->cur.pseudo_root ? rofs : notdir);
        return;
    }
    std::string key;
    if (fs::path_to_key(name, '/', c->cur.key, false, key) != fs::fs_err::ok)
    {
        done(c, op_remove, badname);
        return;
    }
    const fs::share share = c->cur.share;
    const fs::who who = who_for(share);
    auto alive = m_alive;
    // A folder is removed by its key with the slash, and only empty.
    m_store.stat(who, share, key, [this, alive, c, share, who, key](fs::node n)
    {
        if (!*alive)
            return;
        if (n.err != fs::fs_err::ok)
        {
            done(c, op_remove, status_of(n.err));
            return;
        }
        m_store.remove(who, share, n.directory ? key + "/" : key, false, [this, alive, c](fs::fs_err e)
        {
            if (!*alive)
                return;
            if (e != fs::fs_err::ok)
            {
                done(c, op_remove, status_of(e));
                return;
            }
            xdr::writer w;
            w.boolean(false);
            w.u64(0);
            w.u64(1);
            done(c, op_remove, ok, w.out());
        });
    });
}

void connection::do_rename(const std::shared_ptr<compound>& c)
{
    const std::string from(c->args.opaque(255));
    const std::string to(c->args.opaque(255));
    if (!c->args.ok())
    {
        done(c, op_rename, badxdr);
        return;
    }
    if (!c->has_cur || !c->has_saved)
    {
        done(c, op_rename, nofilehandle);
        return;
    }
    if (!c->saved.directory || !c->cur.directory || c->saved.pseudo_root || c->cur.pseudo_root)
    {
        done(c, op_rename, notdir);
        return;
    }
    // A name of no bytes is an invalid argument, not one that is not there (RFC 8881 18.26.3).
    if (from.empty() || to.empty())
    {
        done(c, op_rename, inval);
        return;
    }
    if (c->saved.share.name != c->cur.share.name)
    {
        done(c, op_rename, status_of(fs::fs_err::cross_share));
        return;
    }
    std::string fk, tk;
    if (fs::path_to_key(from, '/', c->saved.key, false, fk) != fs::fs_err::ok ||
        fs::path_to_key(to, '/', c->cur.key, false, tk) != fs::fs_err::ok)
    {
        done(c, op_rename, badname);
        return;
    }
    const fs::share share = c->cur.share;
    const fs::who who = who_for(share);
    auto alive = m_alive;
    const auto answer = [this, c](bool changed)
    {
        // change_info of both folders: not atomic; a rename onto itself changes neither (before == after).
        xdr::writer w;
        for (int i = 0; i < 2; ++i)
        {
            w.boolean(false);
            w.u64(0);
            w.u64(changed ? 1 : 0);
        }
        done(c, op_rename, ok, w.out());
    };
    m_store.stat(who, share, fk, [this, alive, c, share, who, fk, tk, answer](fs::node n)
    {
        if (!*alive)
            return;
        if (n.err != fs::fs_err::ok)
        {
            done(c, op_rename, status_of(n.err));
            return;
        }
        // The same name in the same folder: nothing to do, the source being there (RFC 8881 18.26.3).
        if (fk == tk)
        {
            answer(false);
            return;
        }
        const bool dir = n.directory;
        const std::string src = dir ? fk + "/" : fk, dst = dir ? tk + "/" : tk;
        const auto move = [this, alive, c, who, share, src, dst, answer]()
        {
            m_store.move(who, share, src, dst, true, [this, alive, c, answer](fs::fs_err e)
            {
                if (!*alive)
                    return;
                if (e != fs::fs_err::ok)
                {
                    done(c, op_rename, status_of(e));
                    return;
                }
                answer(true);
            });
        };
        // What the target is decides (RFC 8881 18.26.3): none, or a file onto a file, is moved over; a file onto a
        // folder or a folder onto a file is EXIST; a folder onto an empty folder replaces it, onto one with anything
        // in it is EXIST.
        m_store.stat(who, share, tk, [this, alive, c, who, share, tk, dir, move](fs::node t)
        {
            if (!*alive)
                return;
            if (t.err == fs::fs_err::not_found)
            {
                move();
                return;
            }
            if (t.err != fs::fs_err::ok)
            {
                done(c, op_rename, status_of(t.err));
                return;
            }
            if (t.directory != dir)
            {
                done(c, op_rename, exist);
                return;
            }
            if (!dir)
            {
                move();
                return;
            }
            m_store.remove(who, share, tk + "/", false, [this, alive, c, move](fs::fs_err re)
            {
                if (!*alive)
                    return;
                if (re == fs::fs_err::not_empty)
                {
                    done(c, op_rename, exist);
                    return;
                }
                if (re != fs::fs_err::ok)
                {
                    done(c, op_rename, status_of(re));
                    return;
                }
                move();
            });
        });
    });
}

void connection::do_setattr(const std::shared_ptr<compound>& c)
{
    xdr::reader& r = c->args;
    std::string sid;
    const bool sid_known = take_stateid(*c, sid);
    const std::vector<uint32_t> bits = read_bitmap(r);
    const std::string_view vals = r.opaque(64 * 1024);
    if (!r.ok())
    {
        done(c, op_setattr, badxdr);
        return;
    }
    if (!sid_known)
    {
        done(c, op_setattr, bad_stateid);
        return;
    }
    if (!c->has_cur || c->cur.pseudo_root)
    {
        done(c, op_setattr, !c->has_cur ? nofilehandle : rofs);
        return;
    }
    if (c->cur.share.read_only)
    {
        done(c, op_setattr, rofs);
        return;
    }
    // size (truncate), mode and owners (taken, nothing kept: the share's rights decide), times (kept).
    xdr::reader v(vals);
    bool has_size = false;
    uint64_t size = 0;
    // The access and creation times in ms, the modify time in ns (rsync -t and cp -p compare it to the ns).
    // time_create, time_access_set and time_modify_set, each a FILETIME.
    fs::time_set ts;
    bool has_mode = false, has_owner = false;
    uint32_t new_mode = 0, new_uid = 0, new_gid = 0;
    bool owner_given = false, group_given = false;
    // hidden, system, archive: each set or cleared (bit 0 set, bit 1 cleared) on what the file has.
    uint32_t attr_on = 0, attr_off = 0;
    std::vector<uint32_t> set_bits;
    for (uint32_t a = 0; a < 32 * bits.size(); ++a)
    {
        if (!has(bits, a))
            continue;
        switch (a)
        {
            case fa_size:  has_size = true; size = v.u64(); break;
            case fa_mode:  has_mode = true; new_mode = v.u32(); break;
            case fa_owner:
            case fa_owner_group:
            {
                // A number, as Linux sends one over AUTH_SYS; a name (user@domain) is no owner this server keeps.
                const std::string_view s = v.opaque(1024);
                uint32_t id = 0;
                const auto rc = std::from_chars(s.data(), s.data() + s.size(), id);
                if (s.empty() || rc.ec != std::errc() || rc.ptr != s.data() + s.size())
                {
                    done(c, op_setattr, badowner);
                    return;
                }
                has_owner = true;
                (a == fa_owner ? new_uid : new_gid) = id;
                (a == fa_owner ? owner_given : group_given) = true;
                break;
            }
            case fa_archive:
            case fa_hidden:
            case fa_system:
            {
                const uint32_t bit = a == fa_archive ? 0x20u : a == fa_hidden ? 0x2u : 0x4u;
                (v.boolean() ? attr_on : attr_off) |= bit;
                break;
            }
            case fa_time_create:
            {
                const int64_t secs = static_cast<int64_t>(v.u64());
                const uint32_t ns = v.u32();
                ts.with(fs::time_created, fs::filetime_of_seconds(secs, ns));
                break;
            }
            case fa_time_access_set:
            case fa_time_modify_set:
            {
                const uint32_t how = v.u32();
                int64_t ft = fs::filetime_of_ms_sub(socketley::wall::now_ms());
                if (how == 1)
                {
                    const int64_t secs = static_cast<int64_t>(v.u64());
                    const uint32_t ns = v.u32();
                    ft = fs::filetime_of_seconds(secs, ns);
                    if (a == fa_time_modify_set)
                        ts.written_sub = fs::sub_of_nsec(ns);
                }
                ts.with(a == fa_time_access_set ? fs::time_accessed : fs::time_written, ft);
                break;
            }
            default:
                done(c, op_setattr, attrnotsupp);
                return;
        }
        set(set_bits, a);
    }
    if (!v.ok())
    {
        done(c, op_setattr, badxdr);
        return;
    }
    // No size past the largest object the store keeps, as SMB's end of file (audit R12-H2).
    if (has_size && size > m_store.max_file_bytes())
    {
        done(c, op_setattr, fbig);
        return;
    }
    const fh f = c->cur;
    const fs::who who = who_for(f.share);
    auto alive = m_alive;
    const auto answer0 = [this, c, set_bits](fs::fs_err e)
    {
        xdr::writer w;
        put_bitmap(w, e == fs::fs_err::ok ? set_bits : std::vector<uint32_t>{});
        done(c, op_setattr, e == fs::fs_err::ok ? ok : status_of(e), w.out());
    };
    // Last the mode and owners, and the Windows attributes and the creation time, each kept in the fs part.
    const auto answer = [this, alive, f, who, has_mode, new_mode, has_owner, new_uid, new_gid, owner_given,
                         group_given, attr_on, attr_off, ts, answer0](fs::fs_err e)
    {
        if (e != fs::fs_err::ok || f.directory || (!has_mode && !has_owner && !attr_on && !attr_off && !ts.has(fs::time_created)))
        {
            answer0(e);
            return;
        }
        const auto basics = [this, alive, f, who, attr_on, attr_off, ts, answer0]()
        {
            if (!attr_on && !attr_off && !ts.has(fs::time_created))
            {
                answer0(fs::fs_err::ok);
                return;
            }
            m_store.stat(who, f.share, f.key, [this, alive, f, who, attr_on, attr_off, ts, answer0](fs::node n)
            {
                if (!*alive)
                    return;
                const uint32_t was = n.has_attrs ? n.attrs : 0x20;
                const uint32_t now_attrs = (was | attr_on) & ~attr_off;
                fs::time_set made;
                if (ts.has(fs::time_created))
                    made.with(fs::time_created, ts.created_ft);
                m_store.set_basics(who, f.share, f.key, made, attr_on || attr_off, now_attrs,
                                   [alive, answer0](fs::fs_err be)
                {
                    if (*alive)
                        answer0(be == fs::fs_err::not_supported ? fs::fs_err::ok : be);
                });
            });
        };
        if (!has_mode && !has_owner)
        {
            basics();
            return;
        }
        // An owner given alone keeps the group the file shows (and the other way round).
        m_store.stat(who, f.share, f.key, [this, alive, f, who, has_mode, new_mode, has_owner, new_uid, new_gid,
                                           owner_given, group_given, basics, answer0](fs::node n)
        {
            if (!*alive)
                return;
            const uint32_t uid = owner_given ? new_uid : n.has_posix ? n.uid : 1000;
            const uint32_t gid = group_given ? new_gid : n.has_posix ? n.gid : 1000;
            m_store.set_posix(who, f.share, f.key, has_mode, new_mode, has_owner, uid, gid,
                              [alive, basics, answer0](fs::fs_err pe)
            {
                if (!*alive)
                    return;
                if (pe != fs::fs_err::ok && pe != fs::fs_err::not_supported)
                    answer0(pe);
                else
                    basics();
            });
        });
    };
    const auto times = [this, alive, f, who, ts, answer]()
    {
        if (!ts.has(fs::time_accessed) && !ts.has(fs::time_written))
        {
            answer(fs::fs_err::ok);
            return;
        }
        // Both are kept: the modify time as the file's from now on (touch -d, cp -p, rsync -t, tar), shown back as set
        // (x-amz-meta-mtime); a folder keeps none.
        const auto access = [this, alive, f, who, ts, answer](fs::fs_err e)
        {
            if (!*alive)
                return;
            if (e != fs::fs_err::ok && e != fs::fs_err::not_supported && e != fs::fs_err::not_found)
            {
                answer(e);
                return;
            }
            if (!ts.has(fs::time_accessed))
            {
                answer(fs::fs_err::ok);
                return;
            }
            fs::time_set at;
            at.with(fs::time_accessed, ts.accessed_ft);
            m_store.set_basics(who, f.share, f.key, at, false, 0, [alive, answer](fs::fs_err e2)
            {
                if (*alive)
                    answer(e2 == fs::fs_err::not_supported ? fs::fs_err::ok : e2);
            });
        };
        // Both on a file (touch, cp -p, rsync -t): one change of the header.
        fs::time_set both;
        both.with(fs::time_accessed, ts.accessed_ft).with(fs::time_written, ts.written_ft);
        both.written_sub = ts.written_sub;
        if (ts.has(fs::time_written) && ts.has(fs::time_accessed) && !f.directory)
            m_store.set_times(who, f.share, f.key, both, [alive, answer](fs::fs_err e)
            {
                if (*alive)
                    answer(e == fs::fs_err::not_supported ? fs::fs_err::ok : e);
            });
        else if (ts.has(fs::time_written) && !f.directory)
            m_store.set_written(who, f.share, f.key, ts.written_ft, ts.written_sub, access);
        else
            access(fs::fs_err::ok);
    };
    if (!has_size || f.directory)
    {
        times();
        return;
    }
    // A size through the open's staging, or one made for it and committed.
    state_table::open_state* s = state_of(sid);
    const auto truncate_on = [this, alive, size, times, answer](std::shared_ptr<fs::staging> st, bool commit)
    {
        st->truncate(size, [alive, st, commit, times, answer](fs::fs_err e)
        {
            if (!*alive)
                return;
            if (e != fs::fs_err::ok)
            {
                answer(e);
                return;
            }
            if (!commit)
            {
                times();
                return;
            }
            st->commit([alive, times, answer, st](fs::fs_err ce)
            {
                if (!*alive)
                    return;
                if (ce != fs::fs_err::ok)
                    answer(ce);
                else
                    times();
            });
        });
    };
    if (s && s->staging)
    {
        s->dirty = true;
        truncate_on(s->staging, false);
        return;
    }
    m_store.stage(who, f.share, f.key, size != 0, [this, alive, truncate_on, answer](fs::fs_err e,
                                                                                    std::shared_ptr<fs::staging> st)
    {
        if (!*alive)
            return;
        if (e != fs::fs_err::ok || !st)
        {
            answer(e != fs::fs_err::ok ? e : fs::fs_err::io);
            return;
        }
        truncate_on(st, true);
    });
}

void connection::do_readlink(const std::shared_ptr<compound>& c)
{
    if (!c->has_cur)
    {
        done(c, op_readlink, nofilehandle);
        return;
    }
    const fh f = c->cur;
    auto alive = m_alive;
    m_store.stat(who_for(f.share), f.share, f.key, [this, alive, c](fs::node n)
    {
        if (!*alive)
            return;
        if (n.err != fs::fs_err::ok || n.link.empty())
        {
            done(c, op_readlink, n.err != fs::fs_err::ok ? status_of(n.err) : inval);
            return;
        }
        xdr::writer w;
        w.opaque(std::string_view(n.link).substr(4));
        done(c, op_readlink, ok, w.out());
    });
}

// ─── Locks ──────────────────────────────────────────────────────────────────

void connection::do_lock(const std::shared_ptr<compound>& c, uint32_t opnum)
{
    xdr::reader& r = c->args;
    const uint32_t type = r.u32();
    std::string sid;
    bool sid_known = true;
    uint64_t off = 0, len = 0;
    bool reclaim = false;
    if (opnum == op_lock)
    {
        reclaim = r.boolean();
        off = r.u64();
        len = r.u64();
        const bool new_owner = r.boolean();
        if (new_owner)
        {
            r.u32();
            sid_known = take_stateid(*c, sid);
            r.u32();
            r.u64();
            r.opaque(1024);
        }
        else
        {
            sid_known = take_stateid(*c, sid);
            r.u32();
        }
    }
    else if (opnum == op_lockt)
    {
        off = r.u64();
        len = r.u64();
        r.u64();
        r.opaque(1024);
    }
    else
    {
        r.u32();
        sid_known = take_stateid(*c, sid);
        off = r.u64();
        len = r.u64();
    }
    (void)type;
    if (!r.ok())
    {
        done(c, opnum, badxdr);
        return;
    }
    if (!sid_known)
    {
        done(c, opnum, bad_stateid);
        return;
    }
    if (opnum == op_lock && reclaim != m_st.in_grace(socketley::wall::now_ms()))
    {
        done(c, opnum, reclaim ? no_grace : grace);
        return;
    }
    if (opnum == op_lockt)
    {
        // Tested through an open of the file this table has (its own locks are not in its way), or one made for the
        // test and let go: whether another's lock covers what a lock of this type would.
        if (!c->has_cur || c->cur.directory || c->cur.pseudo_root)
        {
            done(c, opnum, !c->has_cur ? nofilehandle : isdir);
            return;
        }
        const uint64_t tl = len == ~uint64_t{0} ? ~uint64_t{0} - off : len;
        const bool w = type == write_lt || type == writew_lt;
        const auto answer = [this, c, opnum, off, len](bool blocked)
        {
            if (!blocked)
            {
                done(c, opnum, ok);
                return;
            }
            // LOCK4denied: the range asked (the lock in the way is not told), its type, no owner.
            xdr::writer d;
            d.u64(off);
            d.u64(len);
            d.u32(write_lt);
            d.u64(0);
            d.opaque({});
            done(c, opnum, denied, d.out());
        };
        // The asking client's own open of the file: blocked() leaves an open's own locks out, so another client's open
        // would count this client's locks as no one's, and a lock in the way as none when it is its holder's.
        const auto sess = m_st.sessions.find(c->session);
        const uint64_t asker = sess == m_st.sessions.end() ? 0 : sess->second.client;
        for (const auto& [other_id, st] : m_st.states)
            if (st.lock_of.empty() && !st.deleg && st.handle && st.client == asker && st.key == c->cur.key &&
                st.share.name == c->cur.share.name)
            {
                answer(st.handle->blocked(off, tl, w));
                return;
            }
        fs::open_ask ask;
        ask.uses = 0;
        ask.shares = fs::use_all;
        ask.may_wait = false;
        auto alive = m_alive;
        m_store.open(who_for(c->cur.share), c->cur.share, c->cur.key, ask,
                     [alive, answer, off, tl, w](fs::fs_err e, std::shared_ptr<fs::handle> h, fs::open_got)
        {
            if (!*alive)
                return;
            const bool blocked = e == fs::fs_err::ok && h && h->blocked(off, tl, w);
            if (h)
                h->closing([](bool, bool) {});
            answer(blocked);
        });
        return;
    }
    const std::string other = sid.substr(4);
    const auto it = m_st.states.find(other);
    if (it == m_st.states.end())
    {
        done(c, opnum, bad_stateid);
        return;
    }
    // A LOCK of an open makes a lock stateid of its own; of a lock stateid, works under it.
    const std::string open_other = it->second.lock_of.empty() ? other : it->second.lock_of;
    const auto op = m_st.states.find(open_other);
    if (op == m_st.states.end() || !op->second.handle)
    {
        done(c, opnum, bad_stateid);
        return;
    }
    // A range of no bytes is no range (RFC 8881 18.10.4, 18.12.4).
    if (len == 0)
    {
        done(c, opnum, inval);
        return;
    }
    // NFS's length of all ones is to the end of the file.
    const uint64_t l = len == ~uint64_t{0} ? ~uint64_t{0} - off : len;
    const bool exclusive = type == write_lt || type == writew_lt;
    // What the lock owner holds changes as POSIX has it: every range of its own that [off, off + l) meets is given
    // up and what lies outside it taken again, and a LOCK takes [off, off + l) besides, all at once (relock).
    const std::vector<fs::range_req> mine =
        it->second.lock_of.empty() ? std::vector<fs::range_req>{} : it->second.ranges;
    std::vector<fs::range_req> give_up, take, after;
    const uint64_t end = off + l;
    for (const fs::range_req& h : mine)
    {
        const uint64_t hend = h.off + h.len;
        if (hend <= off || h.off >= end)
        {
            after.push_back(h);
            continue;
        }
        give_up.push_back(h);
        if (h.off < off)
            take.push_back({h.off, off - h.off, h.exclusive});
        if (hend > end)
            take.push_back({end, hend - end, h.exclusive});
    }
    after.insert(after.end(), take.begin(), take.end());
    if (opnum == op_lock)
    {
        take.push_back({off, l, exclusive});
        after.push_back({off, l, exclusive});
    }
    auto alive = m_alive;
    // Asked again, once, after the clients whose lease ran out that hold locks in its way were let go.
    auto attempt = std::make_shared<std::function<void(bool)>>();
    *attempt = [this, alive, c, opnum, other, open_other, after, give_up = std::move(give_up), take = std::move(take),
                self = std::weak_ptr(attempt)](bool retried)
    {
        const auto o = m_st.states.find(open_other);
        if (o == m_st.states.end() || !o->second.handle)
        {
            done(c, opnum, bad_stateid);
            return;
        }
        const fs::share sh = o->second.share;
        const std::string k = o->second.key;
        const uint64_t asker = o->second.client;
        o->second.handle->relock(give_up, take, [this, alive, c, opnum, other, open_other, after, retried, sh, k, asker,
                                                 again = self.lock()](fs::fs_err e)
        {
            if (!*alive)
                return;
            if (e == fs::fs_err::lock_conflict && !retried && again &&
                revoke_expired(sh, k, asker, [alive, again]()
                {
                    if (*alive)
                        (*again)(true);
                }))
                return;
            if (e == fs::fs_err::lock_conflict || e == fs::fs_err::sharing)
            {
                // LOCK4denied: offset, length, type, owner (unknown here: zeros).
                xdr::writer w;
                w.u64(0);
                w.u64(~uint64_t{0});
                w.u32(write_lt);
                w.u64(0);
                w.opaque({});
                done(c, opnum, denied, w.out());
                return;
            }
            if (e != fs::fs_err::ok)
            {
                done(c, opnum, status_of(e));
                return;
            }
            xdr::writer w;
            const auto lk = m_st.states.find(other);
            if (opnum == op_lock && lk != m_st.states.end() && lk->second.lock_of.empty())
            {
                const auto src = m_st.states.find(open_other);
                state_table::open_state ls;
                if (src != m_st.states.end())
                {
                    ls.client = src->second.client;
                    ls.share = src->second.share;
                    ls.key = src->second.key;
                }
                ls.lock_of = open_other;
                ls.ranges = after;
                uint32_t seqid = 0;
                std::string o2;
                w.raw(new_stateid(std::move(ls), seqid, o2));
            }
            else if (lk != m_st.states.end())
            {
                lk->second.ranges = after;
                ++lk->second.seqid;
                w.u32(lk->second.seqid);
                w.fixed(other);
            }
            else
            {
                w.u32(0);
                w.fixed(other);
            }
            done(c, opnum, ok, w.out());
        });
    };
    (*attempt)(false);
}

void connection::do_test_stateid(const std::shared_ptr<compound>& c)
{
    const uint32_t n = c->args.count(1024, 16);
    xdr::writer w;
    w.u32(n);
    for (uint32_t i = 0; i < n && c->args.ok(); ++i)
    {
        const std::string sid(c->args.fixed(16));
        const auto it = m_st.states.find(sid.substr(4));
        w.u32(it == m_st.states.end() ? bad_stateid : it->second.revoked ? deleg_revoked : ok);
    }
    if (!c->args.ok())
    {
        done(c, op_test_stateid, badxdr);
        return;
    }
    done(c, op_test_stateid, ok, w.out());
}

// ─── Delegations ────────────────────────────────────────────────────────────

void connection::delegate(const std::shared_ptr<compound>& c, const fs::share& share, const std::string& key,
                          const std::string& fh, bool write, uint32_t want, std::function<void(std::string)> then)
{
    if (want == share_access_want_no_deleg)
    {
        xdr::writer w;
        w.u32(open_delegate_none_ext);
        w.u32(wnd4_not_wanted);
        then(w.take());
        return;
    }
    const auto none = [then]()
    {
        xdr::writer w;
        w.u32(0);   // OPEN_DELEGATE_NONE
        then(w.take());
    };
    const auto s = m_st.sessions.find(c->session);
    if (s == m_st.sessions.end() || !s->second.back_send || s->second.back_alive.expired() ||
        m_st.states.size() >= state_table::max_states)
    {
        none();
        return;
    }
    const uint64_t client = s->second.client;
    if (m_st.recently_recalled(share.name, key, socketley::wall::now_ms()))
    {
        none();
        return;
    }
    // One delegation of a file per client: a second OPEN of it is under the first. And none while another client
    // has the file open to write (RFC 8881 10.4.1): the lease table breaks a read lease at the write, not at an
    // open that came before it.
    for (const auto& [o, st] : m_st.states)
        if (st.key == key && st.share.name == share.name &&
            ((st.deleg && !st.revoked && st.client == client) || (!st.deleg && st.write && st.client != client)))
        {
            none();
            return;
        }
    // The lease is the client's for this file: its other opens of it do not break it, any other client's do.
    fs::open_ask ask;
    ask.uses = 0;
    ask.shares = fs::use_all;
    ask.may_wait = false;
    ask.lease.key = "nfs:" + std::to_string(client) + ":" + key;
    ask.lease.want = fs::cache_read | fs::cache_handle | (write ? fs::cache_write : 0);
    auto alive = m_alive;
    const std::string session = c->session;
    m_store.open(who_for(share), share, key, ask,
                 [this, alive, share, key, fh, write, client, session, none, then](
                     fs::fs_err e, std::shared_ptr<fs::handle> h, fs::open_got got)
    {
        if (!*alive)
        {
            if (h)
                h->closing([](bool, bool) {});
            return;
        }
        const bool read = e == fs::fs_err::ok && h && (got.lease_state & fs::cache_read) && !got.breaking;
        const bool wr = read && write && (got.lease_state & fs::cache_write);
        if (!read || (write && !wr))
        {
            if (h)
                h->closing([](bool, bool) {});
            none();
            return;
        }
        state_table::open_state d;
        d.client = client;
        d.share = share;
        d.key = key;
        d.deleg = wr ? 2 : 1;
        d.session = session;
        d.fh = fh;
        d.handle = h;
        uint32_t seqid = 0;
        std::string other;
        const std::string sid = new_stateid(std::move(d), seqid, other);
        m_store.stat(who_for(share), share, key, [this, alive, other](fs::node n)
        {
            if (!*alive || n.err != fs::fs_err::ok)
                return;
            if (const auto st = m_st.states.find(other); st != m_st.states.end() && !st->second.recalled_ms)
                st->second.deleg_change = change_of(n);
        });
        // A break of the lease, which another client's open makes, is the delegation's recall.
        h->on_break([this, alive, other](const fs::lease_break&)
        {
            if (*alive)
                recall(other);
        });
        xdr::writer w;
        w.u32(wr ? 2 : 1);   // OPEN_DELEGATE_WRITE, OPEN_DELEGATE_READ
        w.raw(sid);
        w.boolean(false);    // recall
        if (wr)
        {
            // nfs_space_limit4: NFS_LIMIT_SIZE, no limit.
            w.u32(1);
            w.u64(~uint64_t{0});
        }
        // nfsace4: ALLOW, no flags, no mask, no one: the client asks ACCESS for what it may do.
        w.u32(0);
        w.u32(0);
        w.u32(0);
        w.opaque({});
        then(w.take());
    });
}

bool connection::revoked(std::string_view stateid) const
{
    if (stateid.size() != 16)
        return false;
    const auto it = m_st.states.find(std::string(stateid.substr(4)));
    return it != m_st.states.end() && it->second.revoked;
}

bool connection::deleg_in_way(const fs::share& share, const std::string& key, uint64_t client, bool write)
{
    // A read delegation is in the way of an open to write, a write delegation of any (RFC 8881 10.4.1); the
    // client's own are not.
    std::vector<std::string> in_way;
    for (const auto& [o, st] : m_st.states)
        if (st.deleg && !st.revoked && st.client != client && st.key == key && st.share.name == share.name &&
            (write || st.deleg == 2))
            in_way.push_back(o);
    const int64_t now = socketley::wall::now_ms();
    const int64_t lease = static_cast<int64_t>(m_cfg.lease_secs) * 1000;
    bool wait = false;
    for (const std::string& o : in_way)
    {
        auto d = m_st.states.find(o);
        if (d->second.recalled_ms == 0)
        {
            recall(o);   // which, with no back channel to tell the client, gives the delegation up
            wait = wait || m_st.states.contains(o);
            continue;
        }
        if (now - d->second.recalled_ms < lease)
        {
            wait = true;
            continue;
        }
        // Not returned within a lease of its recall: revoked, its lease let go, its stateid kept for the client to
        // be told of and free.
        if (d->second.handle)
            d->second.handle->closing([](bool, bool) {});
        d->second.handle.reset();
        d->second.revoked = true;
        if (const auto cl = m_st.clients.find(d->second.client); cl != m_st.clients.end())
            ++cl->second.revoked;
    }
    return wait;
}

bool state_table::recently_recalled(const std::string& share, const std::string& key, int64_t now_ms)
{
    const auto it = recalled_at.find(share + '\0' + key);
    if (it == recalled_at.end())
        return false;
    if (now_ms - it->second < recall_quiet_ms)
        return true;
    recalled_at.erase(it);
    return false;
}

void state_table::note_recall(const std::string& share, const std::string& key, int64_t now_ms)
{
    // Bounded: once it is large, the entries past their quiet go first, and failing that the whole table.
    if (recalled_at.size() >= max_states)
    {
        std::erase_if(recalled_at, [now_ms](const auto& e) { return now_ms - e.second >= recall_quiet_ms; });
        if (recalled_at.size() >= max_states)
            recalled_at.clear();
    }
    recalled_at[share + '\0' + key] = now_ms;
}

void connection::recall(const std::string& other)
{
    const auto d = m_st.states.find(other);
    if (d == m_st.states.end() || !d->second.deleg || d->second.revoked || d->second.recalled_ms)
        return;
    d->second.recalled_ms = socketley::wall::now_ms();
    m_st.note_recall(d->second.share.name, d->second.key, d->second.recalled_ms);
    const auto s = m_st.sessions.find(d->second.session);
    const auto alive = s == m_st.sessions.end() ? std::shared_ptr<bool>() : s->second.back_alive.lock();
    if (!alive || !*alive || !s->second.back_send)
    {
        // No way to tell the client: the delegation is given up, and the break goes on.
        if (d->second.handle)
            d->second.handle->closing([](bool, bool) {});
        m_st.states.erase(d);
        return;
    }
    state_table::session& ss = s->second;
    // CB_COMPOUND (program cb_program, version 1, procedure 1): CB_SEQUENCE on the back slot, then CB_RECALL.
    xdr::writer w;
    w.u32(m_cb_xid++);
    w.u32(0);   // CALL
    w.u32(2);
    w.u32(ss.cb_program);
    w.u32(1);
    w.u32(1);
    if (ss.cb_flavor == oncrpc::auth_sys)
    {
        xdr::writer cred;
        cred.u32(static_cast<uint32_t>(socketley::wall::now_sec()));
        cred.opaque(ss.cb_machine.empty() ? std::string_view("socketley") : std::string_view(ss.cb_machine));
        cred.u32(ss.cb_uid);
        cred.u32(ss.cb_gid);
        cred.u32(static_cast<uint32_t>(ss.cb_gids.size()));
        for (const uint32_t g : ss.cb_gids)
            cred.u32(g);
        w.u32(oncrpc::auth_sys);
        w.opaque(cred.out());
    }
    else
    {
        w.u32(oncrpc::auth_none);
        w.opaque({});
    }
    w.u32(oncrpc::auth_none);
    w.opaque({});
    w.opaque({});   // tag
    w.u32(ss.minor);   // the session's minor version, which a 4.2 client looks its session up under
    w.u32(0);       // callback_ident (not used in 4.1)
    w.u32(2);
    w.u32(11);      // OP_CB_SEQUENCE
    w.fixed(d->second.session);
    w.u32(++ss.cb_seq);
    w.u32(0);
    w.u32(0);
    w.boolean(false);
    w.u32(0);       // referring call lists
    w.u32(4);       // OP_CB_RECALL
    w.u32(d->second.seqid);
    w.fixed(other);
    w.boolean(false);   // truncate
    w.opaque(d->second.fh);
    ss.back_send(w.take());
}

// ─── NFSv4.1: OPEN_DOWNGRADE ────────────────────────────────────────────────

void connection::do_open_downgrade(const std::shared_ptr<compound>& c)
{
    std::string sid;
    const bool sid_known = take_stateid(*c, sid);
    c->args.u32();
    const uint32_t access = c->args.u32() & share_access_both;
    const uint32_t deny = c->args.u32() & 3;
    if (!c->args.ok())
    {
        done(c, op_open_downgrade, badxdr);
        return;
    }
    if (!sid_known)
    {
        done(c, op_open_downgrade, bad_stateid);
        return;
    }
    const auto it = m_st.states.find(sid.substr(4));
    if (it == m_st.states.end() || !it->second.lock_of.empty())
    {
        done(c, op_open_downgrade, bad_stateid);
        return;
    }
    // Each a part of what the open had (RFC 8881 18.18.3).
    if (!access || (access & ~it->second.access) || (deny & ~it->second.deny))
    {
        done(c, op_open_downgrade, inval);
        return;
    }
    const std::string other = it->first;
    const auto answer = [this, c, other]()
    {
        const auto s = m_st.states.find(other);
        if (s == m_st.states.end())
        {
            done(c, op_open_downgrade, bad_stateid);
            return;
        }
        ++s->second.seqid;
        xdr::writer w;
        w.u32(s->second.seqid);
        w.fixed(other);
        done(c, op_open_downgrade, ok, w.out());
    };
    if (access == it->second.access && deny == it->second.deny)
    {
        answer();
        return;
    }
    // The open table's entry made again with what is left, so a share mode dropped lets others in at once: the old
    // let go first, as the new one asks no more than it had.
    it->second.write = access & share_access_write;
    it->second.access = access;
    it->second.deny = deny;
    if (it->second.handle)
        std::exchange(it->second.handle, nullptr)->closing([](bool, bool) {});
    fs::open_ask ask;
    ask.uses = ((access & share_access_read) ? fs::use_read : 0) | ((access & share_access_write) ? fs::use_write : 0);
    ask.shares = fs::use_all & ~(((deny & 1) ? fs::use_read : 0) | ((deny & 2) ? fs::use_write : 0));
    ask.may_wait = false;
    auto alive = m_alive;
    const fs::share share = it->second.share;
    m_store.open(who_for(share), share, it->second.key, ask,
                 [this, alive, c, other, answer](fs::fs_err e, std::shared_ptr<fs::handle> h, fs::open_got)
    {
        if (!*alive)
            return;
        const auto s = m_st.states.find(other);
        if (s == m_st.states.end())
        {
            if (h)
                h->closing([](bool, bool) {});
            done(c, op_open_downgrade, bad_stateid);
            return;
        }
        if (e != fs::fs_err::ok)
        {
            done(c, op_open_downgrade, status_of(e));
            return;
        }
        s->second.handle = std::move(h);
        answer();
    });
}

// ─── NFSv4.2 (RFC 7862) ─────────────────────────────────────────────────────

std::string connection::open_of(std::string_view stateid) const
{
    if (stateid.size() != 16)
        return {};
    const auto it = m_st.states.find(std::string(stateid.substr(4)));
    if (it == m_st.states.end())
        return {};
    return it->second.lock_of.empty() ? it->first : it->second.lock_of;
}

void connection::with_staging(const std::string& open,
                              std::function<void(fs::fs_err, std::shared_ptr<fs::staging>)> cb)
{
    const auto it = m_st.states.find(open);
    if (it == m_st.states.end())
    {
        cb(fs::fs_err::stale, nullptr);
        return;
    }
    if (it->second.staging)
    {
        cb(fs::fs_err::ok, it->second.staging);
        return;
    }
    auto alive = m_alive;
    m_store.stage(who_for(it->second.share), it->second.share, it->second.key, true,
                  [this, alive, open, cb](fs::fs_err e, std::shared_ptr<fs::staging> st)
    {
        if (!*alive)
            return;
        if (e != fs::fs_err::ok || !st)
        {
            cb(e != fs::fs_err::ok ? e : fs::fs_err::io, nullptr);
            return;
        }
        const auto again = m_st.states.find(open);
        if (again == m_st.states.end())
        {
            cb(fs::fs_err::stale, nullptr);
            return;
        }
        if (!again->second.staging)
            again->second.staging = std::move(st);
        cb(fs::fs_err::ok, again->second.staging);
    });
}

void connection::size_of(const fh& f, const std::string& open, std::function<void(fs::fs_err, uint64_t)> cb)
{
    if (const auto it = m_st.states.find(open); it != m_st.states.end() && it->second.staging)
    {
        cb(fs::fs_err::ok, it->second.staging->size());
        return;
    }
    auto alive = m_alive;
    m_store.stat(who_for(f.share), f.share, f.key, [alive, cb](fs::node n)
    {
        if (*alive)
            cb(n.err, n.directory ? 0 : n.size);
    });
}

void connection::ranges_of(const fh& f, const std::string& open, uint64_t off, uint64_t len,
                           std::function<void(std::vector<std::pair<uint64_t, uint64_t>>)> cb)
{
    auto alive = m_alive;
    const auto give = [alive, off, len, cb](fs::fs_err e, std::vector<std::pair<uint64_t, uint64_t>> v)
    {
        if (!*alive)
            return;
        if (e != fs::fs_err::ok)
        {
            v.clear();
            if (len)
                v.emplace_back(off, len);
        }
        std::sort(v.begin(), v.end());
        cb(std::move(v));
    };
    if (!len)
    {
        give(fs::fs_err::ok, {});
        return;
    }
    if (const auto it = m_st.states.find(open); it != m_st.states.end() && it->second.staging)
    {
        it->second.staging->allocated(off, len, give);
        return;
    }
    m_store.allocated(who_for(f.share), f.share, f.key, off, len, give);
}

void connection::do_allocate(const std::shared_ptr<compound>& c, uint32_t opnum)
{
    std::string sid;
    const bool sid_known = take_stateid(*c, sid);
    const uint64_t off = c->args.u64();
    const uint64_t len = c->args.u64();
    if (!c->args.ok())
    {
        done(c, opnum, badxdr);
        return;
    }
    if (!sid_known)
    {
        done(c, opnum, bad_stateid);
        return;
    }
    if (!c->has_cur)
    {
        done(c, opnum, nofilehandle);
        return;
    }
    if (c->cur.directory)
    {
        done(c, opnum, isdir);
        return;
    }
    if (len == 0 || off + len < off)
    {
        done(c, opnum, inval);
        return;
    }
    if (off + len > m_store.max_file_bytes())
    {
        done(c, opnum, fbig);
        return;
    }
    const std::string open = open_of(sid);
    const auto it = m_st.states.find(open);
    if (it == m_st.states.end() && special_stateid(sid))
    {
        special_io(c, opnum, off, len, [opnum, off, len](const std::shared_ptr<fs::staging>& st,
                                                        std::function<void(fs::fs_err)> then)
        {
            allocate_on(st, opnum, off, len, std::move(then));
        }, [this, c, opnum]() { done(c, opnum, ok); });
        return;
    }
    if (it == m_st.states.end())
    {
        done(c, opnum, bad_stateid);
        return;
    }
    if (!it->second.write)
    {
        done(c, opnum, openmode);
        return;
    }
    auto alive = m_alive;
    with_staging(open, [this, alive, c, opnum, off, len, open](fs::fs_err e, std::shared_ptr<fs::staging> st)
    {
        if (e != fs::fs_err::ok)
        {
            done(c, opnum, status_of(e));
            return;
        }
        if (const auto s = m_st.states.find(open); s != m_st.states.end())
        {
            s->second.dirty = true;
            if (s->second.handle)
                s->second.handle->written();
        }
        allocate_on(st, opnum, off, len, [this, alive, c, opnum](fs::fs_err e2)
        {
            if (*alive)
                done(c, opnum, e2 == fs::fs_err::ok ? ok : status_of(e2));
        });
    });
}

void connection::special_io(const std::shared_ptr<compound>& c, uint32_t opnum, uint64_t off, uint64_t len,
                            std::function<void(const std::shared_ptr<fs::staging>&,
                                               std::function<void(fs::fs_err)>)> work,
                            std::function<void()> answer)
{
    if (!c->has_cur)
    {
        done(c, opnum, nofilehandle);
        return;
    }
    if (c->cur.directory || c->cur.pseudo_root)
    {
        done(c, opnum, isdir);
        return;
    }
    fs::open_ask ask;
    ask.uses = fs::use_write;
    ask.shares = fs::use_all;
    ask.may_wait = false;
    auto alive = m_alive;
    const fh f = c->cur;
    m_store.open(who_for(f.share), f.share, f.key, ask,
                 [this, alive, c, opnum, off, len, f, work = std::move(work), answer = std::move(answer)](
                     fs::fs_err e, std::shared_ptr<fs::handle> h, fs::open_got)
    {
        const auto let_go = [h]()
        {
            if (h)
                h->closing([](bool, bool) {});
        };
        if (!*alive)
        {
            let_go();
            return;
        }
        // Another open's deny, or a lock of another's over the range: the special stateid's I/O is the anonymous
        // owner's, held to both (RFC 8881 9.1.4.3, 9.7).
        if (e == fs::fs_err::sharing || (e == fs::fs_err::ok && h && h->blocked(off, len, true)))
        {
            let_go();
            done(c, opnum, locked);
            return;
        }
        // A lease being broken for it: asked again later.
        if (e == fs::fs_err::breaking)
        {
            let_go();
            done(c, opnum, delay);
            return;
        }
        if (e != fs::fs_err::ok || !h)
        {
            let_go();
            done(c, opnum, status_of(e != fs::fs_err::ok ? e : fs::fs_err::io));
            return;
        }
        m_store.stage(who_for(f.share), f.share, f.key, true,
                      [this, alive, c, opnum, h, let_go, work, answer](fs::fs_err se, std::shared_ptr<fs::staging> st)
        {
            if (!*alive)
            {
                let_go();
                return;
            }
            if (se != fs::fs_err::ok || !st)
            {
                let_go();
                done(c, opnum, status_of(se != fs::fs_err::ok ? se : fs::fs_err::io));
                return;
            }
            h->written();
            work(st, [this, alive, c, opnum, st, let_go, answer](fs::fs_err we)
            {
                if (!*alive)
                {
                    let_go();
                    return;
                }
                if (we != fs::fs_err::ok)
                {
                    let_go();
                    done(c, opnum, status_of(we));
                    return;
                }
                st->commit([this, alive, c, opnum, let_go, answer](fs::fs_err ce)
                {
                    let_go();
                    if (!*alive)
                        return;
                    if (ce != fs::fs_err::ok)
                        done(c, opnum, status_of(ce));
                    else
                        answer();
                });
            });
        });
    });
}

void connection::allocate_on(const std::shared_ptr<fs::staging>& st, uint32_t opnum, uint64_t off, uint64_t len,
                             std::function<void(fs::fs_err)> answer)
{
    const uint64_t size = st->size();
    // ALLOCATE: what lies past the end makes the file longer (RFC 7862 15.1.3); the store allocates as it writes.
    if (opnum == op_allocate)
    {
        if (off + len > size)
            st->truncate(off + len, answer);
        else
            answer(fs::fs_err::ok);
        return;
    }
    // DEALLOCATE: a hole within the size, or zeros written where the file holds none; the size stays.
    if (off >= size)
    {
        answer(fs::fs_err::ok);
        return;
    }
    const uint64_t n = std::min(len, size - off);
    st->zero(off, n, [st, off, n, answer](fs::fs_err ze)
    {
        if (ze != fs::fs_err::not_supported)
        {
            answer(ze);
            return;
        }
        // Zeros a megabyte at a time.
        auto at = std::make_shared<uint64_t>(off);
        auto next = std::make_shared<std::function<void(fs::fs_err)>>();
        *next = [st, at, end = off + n, answer, weak = std::weak_ptr<std::function<void(fs::fs_err)>>(next)](
                    fs::fs_err we)
        {
            auto self = weak.lock();
            if (we != fs::fs_err::ok || *at >= end || !self)
            {
                answer(we);
                return;
            }
            const uint64_t piece = std::min<uint64_t>(end - *at, zeros().size());
            const uint64_t from = *at;
            *at += piece;
            st->write(from, std::string_view(zeros()).substr(0, piece), [self](fs::fs_err e3) { (*self)(e3); });
        };
        (*next)(fs::fs_err::ok);
    });
}

struct connection::copy_job
{
    std::shared_ptr<compound> c;
    bool clone{false};
    fh src;
    std::string src_open;
    std::shared_ptr<fs::staging> dst;
    std::string dst_open;
    uint64_t from{0}, to{0}, left{0}, total{0};
    std::string buf;
};

void connection::do_copy(const std::shared_ptr<compound>& c, bool clone)
{
    const uint32_t opnum = clone ? op_clone : op_copy;
    xdr::reader& r = c->args;
    const std::string src_sid(r.fixed(16));
    const std::string dst_sid(r.fixed(16));
    const uint64_t src_off = r.u64();
    const uint64_t dst_off = r.u64();
    const uint64_t count = r.u64();
    if (!clone)
    {
        r.boolean();   // consecutive
        r.boolean();   // synchronous: every copy here is
        if (r.count(16, 4) != 0)
        {
            // A copy from another server (RFC 7862 4.9): not had.
            done(c, opnum, notsupp);
            return;
        }
    }
    if (!r.ok())
    {
        done(c, opnum, badxdr);
        return;
    }
    if (!c->has_cur || !c->has_saved)
    {
        done(c, opnum, nofilehandle);
        return;
    }
    if (c->cur.directory || c->saved.directory)
    {
        done(c, opnum, isdir);
        return;
    }
    if (c->cur.share.name != c->saved.share.name)
    {
        done(c, opnum, status_of(fs::fs_err::cross_share));
        return;
    }
    const std::string dst_open = open_of(dst_sid);
    const auto dit = m_st.states.find(dst_open);
    if (dit == m_st.states.end())
    {
        done(c, opnum, bad_stateid);
        return;
    }
    if (!dit->second.write)
    {
        done(c, opnum, openmode);
        return;
    }
    auto j = std::make_shared<copy_job>();
    j->c = c;
    j->clone = clone;
    j->src = c->saved;
    j->src_open = open_of(src_sid);
    j->dst_open = dst_open;
    j->from = src_off;
    j->to = dst_off;
    auto alive = m_alive;
    size_of(j->src, j->src_open, [this, alive, j, count, opnum](fs::fs_err e, uint64_t size)
    {
        if (e != fs::fs_err::ok)
        {
            done(j->c, opnum, status_of(e));
            return;
        }
        if (j->from > size || (j->clone && count && j->from + count > size))
        {
            done(j->c, opnum, inval);
            return;
        }
        // A count of 0 is to the end; a COPY past it copies what there is.
        j->left = count ? std::min(count, size - j->from) : size - j->from;
        j->total = j->left;
        if (j->to + j->left < j->to || j->to + j->left > m_store.max_file_bytes())
        {
            done(j->c, opnum, fbig);
            return;
        }
        with_staging(j->dst_open, [this, alive, j, opnum](fs::fs_err se, std::shared_ptr<fs::staging> st)
        {
            if (se != fs::fs_err::ok)
            {
                done(j->c, opnum, status_of(se));
                return;
            }
            j->dst = std::move(st);
            if (const auto s = m_st.states.find(j->dst_open); s != m_st.states.end())
            {
                s->second.dirty = true;
                if (s->second.handle)
                    s->second.handle->written();
            }
            // The file system's own copy (a clone where extents are shared) from an open source whose bytes are its
            // pinned ones; through memory otherwise.
            const auto sit = m_st.states.find(j->src_open);
            const bool pinned = sit != m_st.states.end() && sit->second.handle &&
                                (!sit->second.staging || sit->second.staging->settled());
            if (!pinned || j->left == 0)
            {
                copy_chunk(j);
                return;
            }
            j->dst->copy_from(sit->second.handle, j->from, j->left, j->to, [this, alive, j](fs::fs_err ce)
            {
                if (!*alive)
                    return;
                if (ce == fs::fs_err::not_supported)
                {
                    copy_chunk(j);
                    return;
                }
                j->left = ce == fs::fs_err::ok ? 0 : j->left;
                if (ce != fs::fs_err::ok)
                {
                    done(j->c, j->clone ? op_clone : op_copy, status_of(ce));
                    return;
                }
                copy_chunk(j);
            });
        });
    });
}

void connection::copy_chunk(std::shared_ptr<copy_job> j)
{
    const uint32_t opnum = j->clone ? op_clone : op_copy;
    if (j->left == 0)
    {
        if (j->clone)
        {
            done(j->c, opnum, ok);
            return;
        }
        // write_response4 (no callback id: done before the answer), then the copy's requirements as met.
        xdr::writer w;
        w.u32(0);
        w.u64(j->total);
        w.u32(unstable4);
        w.fixed(m_cfg.write_verifier);
        w.boolean(true);
        w.boolean(true);
        done(j->c, opnum, ok, w.out());
        return;
    }
    const uint32_t piece = static_cast<uint32_t>(std::min<uint64_t>(j->left, max_io));
    j->buf.resize(piece);
    auto alive = m_alive;
    const auto got = [this, alive, j, opnum](fs::fs_err e, uint32_t n)
    {
        if (!*alive)
            return;
        if (e != fs::fs_err::ok || n == 0)
        {
            done(j->c, opnum, e != fs::fs_err::ok ? status_of(e) : io);
            return;
        }
        j->dst->write(j->to, std::string_view(j->buf).substr(0, n), [this, alive, j, n, opnum](fs::fs_err we)
        {
            if (!*alive)
                return;
            if (we != fs::fs_err::ok)
            {
                done(j->c, opnum, status_of(we));
                return;
            }
            j->from += n;
            j->to += n;
            j->left -= n;
            copy_chunk(j);
        });
    };
    if (const auto sit = m_st.states.find(j->src_open); sit != m_st.states.end() && sit->second.staging)
    {
        sit->second.staging->read_into(j->from, piece, j->buf.data(), got);
        return;
    }
    m_store.read_into(who_for(j->src.share), j->src.share, j->src.key, j->from, piece, j->buf.data(), got);
}

void connection::do_seek(const std::shared_ptr<compound>& c)
{
    std::string sid;
    const bool sid_known = take_stateid(*c, sid);
    const uint64_t off = c->args.u64();
    const uint32_t what = c->args.u32();
    if (!c->args.ok())
    {
        done(c, op_seek, badxdr);
        return;
    }
    if (!sid_known)
    {
        done(c, op_seek, bad_stateid);
        return;
    }
    if (!c->has_cur)
    {
        done(c, op_seek, nofilehandle);
        return;
    }
    if (c->cur.directory)
    {
        done(c, op_seek, isdir);
        return;
    }
    if (what != content_data && what != content_hole)
    {
        done(c, op_seek, union_notsupp_status());
        return;
    }
    const fh f = c->cur;
    const std::string open = open_of(sid);
    auto alive = m_alive;
    size_of(f, open, [this, alive, c, f, open, off, what](fs::fs_err e, uint64_t size)
    {
        if (e != fs::fs_err::ok)
        {
            done(c, op_seek, status_of(e));
            return;
        }
        if (off >= size)
        {
            done(c, op_seek, nxio);
            return;
        }
        ranges_of(f, open, off, size - off, [this, c, off, what, size](std::vector<std::pair<uint64_t, uint64_t>> v)
        {
            uint64_t at = size;
            if (what == content_data)
            {
                for (const auto& [s, l] : v)
                    if (s + l > off)
                    {
                        at = std::max(s, off);
                        break;
                    }
            }
            else
            {
                // A hole at `off`, or where the data `off` is in ends (one at the end of the file at the latest).
                at = off;
                for (const auto& [s, l] : v)
                {
                    if (s > at)
                        break;
                    if (s + l > at)
                        at = s + l;
                }
                at = std::min(at, size);
            }
            xdr::writer w;
            w.boolean(at >= size);
            w.u64(at);
            done(c, op_seek, ok, w.out());
        });
    });
}

void connection::do_read_plus(const std::shared_ptr<compound>& c)
{
    std::string sid;
    const bool sid_known = take_stateid(*c, sid);
    const uint64_t off = c->args.u64();
    const uint32_t len = std::min<uint32_t>(c->args.u32(), max_io);
    if (!c->args.ok())
    {
        done(c, op_read_plus, badxdr);
        return;
    }
    if (!sid_known)
    {
        done(c, op_read_plus, bad_stateid);
        return;
    }
    if (!c->has_cur)
    {
        done(c, op_read_plus, nofilehandle);
        return;
    }
    if (c->cur.directory)
    {
        done(c, op_read_plus, isdir);
        return;
    }
    const fh f = c->cur;
    const std::string open = open_of(sid);
    auto alive = m_alive;
    // The bytes as READ reads them, then said as data and holes, the holes' zeros not sent (RFC 7862 15.10).
    size_of(f, open, [this, alive, c, f, open, off, len](fs::fs_err e, uint64_t size)
    {
        if (e != fs::fs_err::ok)
        {
            done(c, op_read_plus, status_of(e));
            return;
        }
        const uint32_t want = off >= size ? 0 : static_cast<uint32_t>(std::min<uint64_t>(len, size - off));
        if (want == 0)
        {
            xdr::writer w;
            w.boolean(true);
            w.u32(0);
            done(c, op_read_plus, ok, w.out());
            return;
        }
        ranges_of(f, open, off, want, [this, alive, c, f, open, off, want, size](
                                           std::vector<std::pair<uint64_t, uint64_t>> v)
        {
            auto buf = std::make_shared<std::string>(want, '\0');
            const auto give = [this, alive, c, off, size, buf, v](fs::fs_err re, uint32_t got)
            {
                if (!*alive)
                    return;
                if (re != fs::fs_err::ok)
                {
                    done(c, op_read_plus, status_of(re));
                    return;
                }
                const uint64_t end = off + got;
                xdr::writer body;
                uint32_t parts = 0;
                uint64_t at = off;
                const auto hole = [&](uint64_t to)
                {
                    if (to <= at)
                        return;
                    body.u32(content_hole);
                    body.u64(at);
                    body.u64(to - at);
                    ++parts;
                    at = to;
                };
                for (const auto& [s, l] : v)
                {
                    const uint64_t ds = std::max(s, at), de = std::min(s + l, end);
                    if (de <= ds)
                        continue;
                    hole(ds);
                    body.u32(content_data);
                    body.u64(ds);
                    body.opaque(std::string_view(*buf).substr(ds - off, de - ds));
                    ++parts;
                    at = de;
                }
                hole(end);
                xdr::writer w;
                w.boolean(end >= size);
                w.u32(parts);
                w.raw(body.out());
                done(c, op_read_plus, ok, w.out());
            };
            if (const auto it = m_st.states.find(open); it != m_st.states.end() && it->second.staging)
                it->second.staging->read_into(off, want, buf->data(), give);
            else
                m_store.read_into(who_for(f.share), f.share, f.key, off, want, buf->data(), give);
        });
    });
}

// ─── Extended attributes (RFC 8276) ─────────────────────────────────────────

void connection::do_xattr(const std::shared_ptr<compound>& c, uint32_t opnum)
{
    xdr::reader& r = c->args;
    uint32_t option = setxattr_either;
    std::string name, value;
    uint64_t cookie = 0;
    uint32_t maxcount = 0;
    if (opnum == op_setxattr)
        option = r.u32();
    if (opnum == op_listxattrs)
    {
        cookie = r.u64();
        maxcount = r.u32();
    }
    else
        name.assign(r.opaque(255));
    if (opnum == op_setxattr)
        value.assign(r.opaque(64 * 1024));
    if (!r.ok())
    {
        done(c, opnum, badxdr);
        return;
    }
    if (!c->has_cur || c->cur.pseudo_root)
    {
        done(c, opnum, !c->has_cur ? nofilehandle : notsupp);
        return;
    }
    if ((opnum == op_setxattr || opnum == op_removexattr) && c->cur.share.read_only)
    {
        done(c, opnum, rofs);
        return;
    }
    // The store keeps names as S3 metadata keeps them, in lower case.
    for (char& ch : name)
        ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    const fh f = c->cur;
    const fs::who who = who_for(f.share);
    auto alive = m_alive;
    m_store.xattrs(who, f.share, f.key, [this, alive, c, f, who, opnum, option, name, value, cookie, maxcount](
                                            fs::fs_err e, std::vector<std::pair<std::string, std::string>> all)
    {
        if (!*alive)
            return;
        if (e != fs::fs_err::ok)
        {
            done(c, opnum, status_of(e));
            return;
        }
        const auto found = std::find_if(all.begin(), all.end(), [&name](const auto& p) { return p.first == name; });
        if (opnum == op_getxattr)
        {
            if (found == all.end())
            {
                done(c, opnum, noxattr);
                return;
            }
            xdr::writer w;
            w.opaque(found->second);
            done(c, opnum, ok, w.out());
            return;
        }
        if (opnum == op_listxattrs)
        {
            // Names from the cookie'th on, as many as the client's room takes.
            xdr::writer names;
            uint32_t n = 0;
            uint64_t at = cookie;
            for (; at < all.size(); ++at)
            {
                const size_t need = 4 + (all[at].first.size() + 3) / 4 * 4;
                if (names.size() + need + 16 > maxcount)
                    break;
                names.opaque(all[at].first);
                ++n;
            }
            if (n == 0 && at < all.size())
            {
                done(c, opnum, toosmall);
                return;
            }
            xdr::writer w;
            w.u64(at);
            w.u32(n);
            w.raw(names.out());
            w.boolean(at >= all.size());
            done(c, opnum, ok, w.out());
            return;
        }
        if (opnum == op_removexattr && found == all.end())
        {
            done(c, opnum, noxattr);
            return;
        }
        if (opnum == op_setxattr && ((option == setxattr_create && found != all.end()) ||
                                     (option == setxattr_replace && found == all.end())))
        {
            done(c, opnum, option == setxattr_create ? exist : noxattr);
            return;
        }
        if (opnum == op_setxattr && value.empty())
        {
            // The store keeps no empty value: an empty one is refused rather than taken as a removal.
            done(c, opnum, inval);
            return;
        }
        m_store.set_xattr(who, f.share, f.key, name, opnum == op_removexattr ? std::string() : value,
                          [this, alive, c, opnum](fs::fs_err se)
        {
            if (!*alive)
                return;
            if (se != fs::fs_err::ok)
            {
                done(c, opnum, se == fs::fs_err::too_large ? xattr2big : status_of(se));
                return;
            }
            xdr::writer w;
            put_change_info(w);
            done(c, opnum, ok, w.out());
        });
    });
}

void state_table::load(const std::string& path, int64_t now_ms, uint32_t lease_secs)
{
    m_records_path = path;
    if (path.empty())
        return;
    // An owner a line, in hex.
    if (FILE* f = std::fopen(path.c_str(), "re"))
    {
        char line[2200];
        while (std::fgets(line, sizeof line, f))
        {
            std::string_view l(line);
            while (!l.empty() && (l.back() == '\n' || l.back() == '\r'))
                l.remove_suffix(1);
            std::string owner;
            if (!l.empty() && hex_decode(l, owner))
                m_recorded.insert(std::move(owner));
        }
        std::fclose(f);
    }
    reclaimable = m_recorded;
    grace_until_ms = now_ms + static_cast<int64_t>(lease_secs) * 1000;
}

void state_table::write_records() const
{
    if (m_records_path.empty())
        return;
    // Written whole beside the old and moved over it, so a start never reads half a list.
    const std::string tmp = m_records_path + ".new";
    FILE* f = std::fopen(tmp.c_str(), "we");
    if (!f)
        return;
    bool ok = true;
    for (const std::string& o : m_recorded)
        ok = ok && std::fputs((hex_encode(o) + "\n").c_str(), f) >= 0;
    ok = std::fflush(f) == 0 && ::fsync(::fileno(f)) == 0 && ok;
    std::fclose(f);
    if (!ok || std::rename(tmp.c_str(), m_records_path.c_str()) != 0)
        std::remove(tmp.c_str());
}

void state_table::record(const std::string& owner)
{
    if (m_recorded.insert(owner).second)
        write_records();
}

void state_table::forget(const std::string& owner)
{
    reclaimable.erase(owner);
    if (m_recorded.erase(owner))
        write_records();
}

size_t state_table::expire(int64_t now_ms, uint32_t lease_secs)
{
    // A client that has not renewed in two leases is gone: its sessions, and its opens closed with their writes
    // committed (RFC 8881 8.3: the server may release its state once the lease ran out).
    const int64_t limit = static_cast<int64_t>(lease_secs) * 2000;
    // An RPCSEC_GSS context unused for two hours is forgotten; its client makes another from its ticket.
    std::erase_if(gss, [now_ms](const auto& p) { return now_ms - p.second.used_ms > 2 * 3600 * 1000; });
    std::vector<uint64_t> gone;
    for (const auto& [id, cl] : clients)
        if (now_ms - cl.renewed_ms > limit)
            gone.push_back(id);
    for (const uint64_t id : gone)
        drop(id);
    return gone.size();
}

void state_table::drop(uint64_t id)
{
    drop(id, {});
}

void state_table::drop(uint64_t id, std::function<void()> done)
{
    // `done` once the last of the client's opens is closed: one count a close, and one for the loop itself.
    auto left = std::make_shared<size_t>(1);
    const auto one_closed = [left, done]()
    {
        if (--*left == 0 && done)
            done();
    };
    if (const auto cl = clients.find(id); cl != clients.end())
        forget(cl->second.owner);
    clients.erase(id);
    std::erase_if(sessions, [id](const auto& p) { return p.second.client == id; });
    for (auto it = states.begin(); it != states.end();)
    {
        if (it->second.client != id)
        {
            ++it;
            continue;
        }
        auto s = std::make_shared<open_state>(std::move(it->second));
        it = states.erase(it);
        ++*left;
        const auto close = [s, one_closed]()
        {
            if (s->handle)
                s->handle->closing([one_closed](bool, bool) { one_closed(); });
            else
                one_closed();
        };
        if (s->staging && s->dirty)
            s->staging->commit([close](fs::fs_err) { close(); });
        else
            close();
    }
    one_closed();
}

}   // namespace socketley::storage::nfs
