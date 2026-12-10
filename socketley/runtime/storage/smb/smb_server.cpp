#include "smb_server.h"
#include "../../../shared/util/string_fill.h"
#include "smb_ifinfo.h"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <ctime>
#include <cstring>

#include "../../../shared/crypto/mac.h"
#include "../../../shared/crypto/ntlm.h"
#include "../../../shared/crypto/spnego.h"
#include "../../../shared/storage/fs_handles.h"
#include "../../../shared/storage/fs_names.h"
#include "../../../shared/util/spare_buffers.h"
#include "../../../shared/util/der.h"
#include "../../../shared/crypto/krb5_acceptor.h"
#include "../../../shared/crypto/krb5_codec.h"
#include "../../../shared/persist/read_file.h"
#include "../../../shared/persist/replaced_file.h"
#include "../../../shared/util/hex.h"
#include "../../../shared/util/random_id.h"
#include "../../../shared/util/unicode.h"

namespace socketley::storage::smb
{

namespace
{

// One request's view of what its many closures keep unchanged (the share, who asks): copied as a pointer, not as the
// strings it holds.
template <class T>
struct held
{
    std::shared_ptr<const T> p;
    operator const T&() const { return *p; }
    const T* operator->() const { return p.get(); }
};

// What a share lets a user do, as MaximalAccess and the create context MxAc report it.
constexpr uint32_t access_all  = 0x001F01FF;
constexpr uint32_t access_read = 0x001200A9;
// DesiredAccess bits that write: data, append, EA, attributes, DELETE, WRITE_DAC, WRITE_OWNER, GENERIC_WRITE/ALL.
constexpr uint32_t access_writes = 0x00000002 | 0x00000004 | 0x00000010 | 0x00000100 | 0x00010000 | 0x00040000 |
                                   0x00080000 | 0x40000000 | 0x10000000;
// MAXIMUM_ALLOWED, which asks for whatever the share gives: writing where it may, reading where it is read only.
constexpr uint32_t access_maximum = 0x02000000;
// FILE_LIST_DIRECTORY, and the generic rights that hold it.
constexpr uint32_t access_list_directory = 0x00000001, access_generic_read = 0x80000000, access_generic_all = 0x10000000;
// DELETE, which a rename needs of the open it is made through (MS-FSA 2.1.5.15.12).
constexpr uint32_t access_delete = 0x00010000;
// A stat open's access: FILE_READ_ATTRIBUTES, FILE_WRITE_ATTRIBUTES, READ_CONTROL, SYNCHRONIZE (MS-FSA 2.1.5.1.2);
// against an oplock READ_CONTROL is no stat open (smbtorture smb2.oplock.statopen1, smb2.lease.statopen4).
constexpr uint32_t stat_access = 0x00000080 | 0x00000100 | 0x00020000 | 0x00100000;
constexpr uint32_t stat_access_oplock = 0x00000080 | 0x00000100 | 0x00100000;
// What READ needs of the open's access (MS-SMB2 3.3.5.12): FILE_READ_DATA or FILE_EXECUTE, or a right that holds one.
constexpr uint32_t access_reads_data = 0x00000001 | 0x00000020 | 0x80000000 | 0x20000000 | 0x10000000 | 0x02000000;
// What WRITE needs (3.3.5.13): FILE_WRITE_DATA or FILE_APPEND_DATA, or a right that holds one; writing attributes,
// EAs or a DACL, or DELETE, does not let it write the bytes.
constexpr uint32_t access_writes_data = 0x00000002 | 0x00000004 | 0x40000000 | 0x10000000 | 0x02000000;
// A listing is read from the store a page at a time.
constexpr size_t list_page = 1000;

void put16(std::string& out, uint16_t v)
{
    out += static_cast<char>(v & 0xff);
    out += static_cast<char>(v >> 8);
}

void put32(std::string& out, uint32_t v)
{
    put16(out, static_cast<uint16_t>(v));
    put16(out, static_cast<uint16_t>(v >> 16));
}

void put64(std::string& out, uint64_t v)
{
    put32(out, static_cast<uint32_t>(v));
    put32(out, static_cast<uint32_t>(v >> 32));
}

// A persistent file id no other open of the worker has: random, so the durable table, which every connection of a
// worker parks its opens in by it, never takes one for another.
uint64_t persistent_id()
{
    uint64_t v = 0;
    if (!socketley::random_bytes(&v, sizeof v) || v == 0 || v == ~uint64_t{0})
        v = 0x5c5c5c5c5c5c5c5cull ^ static_cast<uint64_t>(::time(nullptr));
    return v;
}

}   // namespace

// A persistent open as the durable table's file keeps it, tab-separated: its persistent id, the user, the CreateGuid,
// the share, the key, writable, the access and share access, the lease (its key in the table, the client's key, v2,
// what it caches), whether an oplock, its timeout, its byte-range locks (offset:length:x|s, comma-separated), once
// parked the time its client must be back by, and its ClientGuid; a line written before them has 15 to 17 fields; hex
// where bytes.
std::string persistent_line(const connection::open_record& r)
{
    const auto hx = [](std::string_view b) { return hex_encode(b); };
    std::string locks;
    for (const fs::range_req& l : r.locks)
        locks += (locks.empty() ? "" : ",") + std::to_string(l.off) + ":" + std::to_string(l.len) + (l.exclusive ? ":x" : ":s");
    return std::to_string(r.id) + "\t" + hx(r.user) + "\t" + hx(r.create_guid) + "\t" + hx(r.share) + "\t" +
           hx(r.key) + "\t" + (r.writable ? "1" : "0") + "\t" + std::to_string(r.access) + "\t" +
           std::to_string(r.share_access) + "\t" + hx(r.fs_lease_key) + "\t" + hx(r.lease_key) + "\t" +
           (r.lease_v2 ? "1" : "0") + "\t" + std::to_string(r.cached) + "\t" + (r.leased ? "1" : "0") +
           (r.oplock ? "\t1\t" : "\t0\t") + std::to_string(r.durable_ms) + "\t" + locks + "\t" +
           std::to_string(r.deadline_ms) + "\t" + hx(r.client_guid) + "\n";
}

bool parse_persistent_line(std::string_view line, connection::open_record& r)
{
    std::vector<std::string_view> f;
    for (size_t at = 0; at <= line.size();)
    {
        const size_t tab = std::min(line.find('\t', at), line.size());
        f.push_back(line.substr(at, tab - at));
        at = tab + 1;
    }
    const auto num = [](std::string_view s, auto& out)
    {
        return std::from_chars(s.data(), s.data() + s.size(), out).ec == std::errc{};
    };
    r.locks.clear();
    if (f.size() >= 16 && !f[15].empty())
        for (size_t at = 0; at <= f[15].size();)
        {
            const size_t comma = std::min(f[15].find(',', at), f[15].size());
            const std::string_view one = f[15].substr(at, comma - at);
            at = comma + 1;
            const size_t c1 = one.find(':'), c2 = one.rfind(':');
            fs::range_req l;
            if (c1 == std::string_view::npos || c2 == c1 || !num(one.substr(0, c1), l.off) ||
                !num(one.substr(c1 + 1, c2 - c1 - 1), l.len) || (one.substr(c2 + 1) != "x" && one.substr(c2 + 1) != "s") ||
                r.locks.size() >= 4096)
                return false;
            l.exclusive = one.substr(c2 + 1) == "x";
            r.locks.push_back(l);
        }
    // A line of the builds before the deadline was kept has 15 or 16 fields: its open counts its time from the restart.
    r.deadline_ms = 0;
    if (f.size() >= 17 && !num(f[16], r.deadline_ms))
        return false;
    r.client_guid.clear();
    if (f.size() == 18 && (!hex_decode(f[17], r.client_guid) || (!r.client_guid.empty() && r.client_guid.size() != 16)))
        return false;
    const bool fields = f.size() >= 15 && f.size() <= 18;
    return fields && num(f[0], r.id) && hex_decode(f[1], r.user) && hex_decode(f[2], r.create_guid) &&
           hex_decode(f[3], r.share) && hex_decode(f[4], r.key) && num(f[6], r.access) && num(f[7], r.share_access) &&
           hex_decode(f[8], r.fs_lease_key) && hex_decode(f[9], r.lease_key) && num(f[11], r.cached) &&
           num(f[14], r.durable_ms) && (r.writable = f[5] == "1", r.lease_v2 = f[10] == "1", r.leased = f[12] == "1",
                                        r.oplock = f[13] == "1", true) &&
           !r.key.empty() && r.lease_key.size() <= 16;
}

namespace
{

// The persistent open's line in `table` with the time its client must be back by (0: its client holds it again).
void set_deadline(durable_table& table, uint64_t id, uint64_t deadline_ms)
{
    const auto it = table.persistent.find(id);
    connection::open_record rec;
    if (it == table.persistent.end() || it->second.empty() ||
        !parse_persistent_line(std::string_view(it->second).substr(0, it->second.size() - 1), rec))
        return;
    rec.deadline_ms = deadline_ms;
    it->second = persistent_line(rec);
    table.persistent_dirty = true;
}

// A symbolic link's target as node::link keeps it, out of a reparse buffer a client set (MS-FSCC 2.1.2): a Windows
// symlink (its print name, else its substitute name less "\\??\\"), an NFS-style one (cifs reparse=nfs) or a WSL
// one; empty for one that is none of them or malformed.
std::string link_of_reparse(std::string_view in)
{
    if (in.size() < 8)
        return {};
    const auto rd16 = [&in](size_t at) { return static_cast<uint16_t>(static_cast<uint8_t>(in[at]) | static_cast<uint8_t>(in[at + 1]) << 8); };
    const auto rd32 = [&](size_t at) { return static_cast<uint32_t>(rd16(at)) | static_cast<uint32_t>(rd16(at + 2)) << 16; };
    const uint32_t tag = rd32(0);
    const uint16_t len = rd16(4);
    if (in.size() < 8u + len)
        return {};
    const std::string_view d = in.substr(8, len);
    std::string target;
    bool relative = false;
    if (tag == reparse_tag_symlink)
    {
        if (d.size() < 12)
            return {};
        const auto dd16 = [&d](size_t at) { return static_cast<uint16_t>(static_cast<uint8_t>(d[at]) | static_cast<uint8_t>(d[at + 1]) << 8); };
        const uint16_t so = dd16(0), sl = dd16(2), po = dd16(4), pl = dd16(6);
        relative = (static_cast<uint8_t>(d[8]) & 1) != 0;
        const std::string_view buf = d.substr(12);
        const bool print = pl && static_cast<size_t>(po) + pl <= buf.size();
        const size_t off = print ? po : so, n = print ? pl : sl;
        if (off + n > buf.size() || n % 2 || !unicode::from_utf16le(buf.substr(off, n), target))
            return {};
        if (target.starts_with("\\??\\"))
            target.erase(0, 4);
    }
    else if (tag == reparse_tag_nfs)
    {
        // Its type (8 bytes, "LNK") and the target in UTF-16.
        if (d.size() < 8 || d.substr(0, 3) != "LNK" || (d.size() - 8) % 2 ||
            !unicode::from_utf16le(d.substr(8), target))
            return {};
        relative = !target.starts_with("/");
    }
    else if (tag == reparse_tag_lx_symlink)
    {
        if (d.size() < 4)
            return {};
        target.assign(d.substr(4));
        relative = !target.starts_with("/");
    }
    else
        return {};
    if (target.empty() || target.size() > 4096 || target.find('\0') != std::string::npos)
        return {};
    std::replace(target.begin(), target.end(), '\\', '/');
    return (relative ? "rel:" : "abs:") + target;
}

// An error response telling a client its CREATE stopped on the symbolic link `link` (MS-SMB2 2.2.2.2.1), which it then
// follows itself: in 3.1.1 inside an error context (2.2.2.1), before it as the error data alone.
std::string symlink_error(std::string_view link, uint16_t dialect);

// The REPARSE_DATA_BUFFER of a symbolic link (IO_REPARSE_TAG_SYMLINK) whose target `link` names, as GET_REPARSE_POINT
// and a STOPPED_ON_SYMLINK answer carry it; `head` false leaves out the tag and length (an error response's form).
std::string symlink_data(std::string_view link, bool& relative, std::string& wide)
{
    relative = link.starts_with("rel:");
    std::string path(link.substr(std::min<size_t>(4, link.size())));
    std::replace(path.begin(), path.end(), '/', '\\');
    wide.clear();
    if (!unicode::to_utf16le(path, wide))
        wide.clear();
    std::string d;
    put16(d, 0);
    put16(d, static_cast<uint16_t>(wide.size()));
    put16(d, static_cast<uint16_t>(wide.size()));
    put16(d, static_cast<uint16_t>(wide.size()));
    put32(d, relative ? 1 : 0);
    d += wide;
    d += wide;
    return d;
}

std::string symlink_error(std::string_view link, uint16_t dialect)
{
    bool rel = false;
    std::string wide;
    const std::string d = symlink_data(link, rel, wide);
    // SYMLINK_ERROR_RESPONSE: its length after itself, 'SYML', the tag, the reparse data length, the unparsed part (none:
    // the link is the last name), then the names as in the reparse buffer.
    std::string sym;
    put32(sym, 0x4C4D5953);
    put32(sym, reparse_tag_symlink);
    put16(sym, static_cast<uint16_t>(d.size()));
    put16(sym, 0);
    sym += d;
    std::string err;
    put32(err, static_cast<uint32_t>(sym.size()));
    err += sym;
    std::string out;
    put16(out, 9);
    if (dialect == 0x0311)
    {
        std::string ctx;
        put32(ctx, static_cast<uint32_t>(err.size()));
        put32(ctx, 0);
        ctx += err;
        while (ctx.size() % 8)
            ctx += '\0';
        out += '\x01';
        out += '\0';
        put32(out, static_cast<uint32_t>(ctx.size()));
        out += ctx;
        return out;
    }
    out += '\0';
    out += '\0';
    put32(out, static_cast<uint32_t>(err.size()));
    out += err;
    return out;
}


uint16_t le16(std::string_view s, size_t at)
{
    return static_cast<uint16_t>(static_cast<uint8_t>(s[at]) | static_cast<uint8_t>(s[at + 1]) << 8);
}

uint32_t le32(std::string_view s, size_t at)
{
    return static_cast<uint32_t>(le16(s, at)) | static_cast<uint32_t>(le16(s, at + 2)) << 16;
}

uint64_t le64(std::string_view s, size_t at)
{
    return static_cast<uint64_t>(le32(s, at)) | static_cast<uint64_t>(le32(s, at + 4)) << 32;
}

std::string random_bytes(size_t n)
{
    std::string s(n, '\0');
    if (!socketley::random_bytes(s.data(), n))
        s.clear();
    return s;
}

// The share's name from "\\server\share".
std::string share_name(std::string_view path)
{
    const size_t slash = path.rfind('\\');
    return std::string(slash == std::string_view::npos ? path : path.substr(slash + 1));
}

// The id a key has at every open, the same as storage_fs gives a listing's entries.
uint64_t stable_id(std::string_view bucket, std::string_view key)
{
    return fs::default_file_id(bucket, key);
}

// FILE_FULL_EA_INFORMATION entries (MS-FSCC 2.4.15) of `eas`, each aligned to 4 bytes; names as Windows writes them,
// in upper case.
std::string full_ea_list(const std::vector<std::pair<std::string, std::string>>& eas)
{
    std::string out;
    for (size_t i = 0; i < eas.size(); ++i)
    {
        // As kept, in the case they were set in: Windows matches EA names without case, Linux's getfattr -n with.
        const std::string& name = eas[i].first;
        const size_t start = out.size();
        const std::string& value = eas[i].second;
        if (name.size() > 255 || value.size() > 0xFFFF)
            continue;
        out.append(4, '\0');
        out += '\0';
        out += static_cast<char>(name.size());
        out += static_cast<char>(value.size() & 0xFF);
        out += static_cast<char>(value.size() >> 8);
        out += name;
        out += '\0';
        out += value;
        if (i + 1 < eas.size())
        {
            while ((out.size() - start) % 4)
                out += '\0';
            const uint32_t next = static_cast<uint32_t>(out.size() - start);
            for (int b = 0; b < 4; ++b)
                out[start + static_cast<size_t>(b)] = static_cast<char>(next >> (8 * b));
        }
    }
    return out;
}

// The entries of a FILE_FULL_EA_INFORMATION list, names as given (the store keeps one entry a name whatever its case,
// and the case it was last set in: xfstests generic/337); false for one that does not hold together.
bool parse_full_ea_list(std::string_view in, std::vector<std::pair<std::string, std::string>>& out)
{
    size_t at = 0;
    for (;;)
    {
        if (in.size() - at < 8)
            return false;
        const uint32_t next = static_cast<uint32_t>(static_cast<unsigned char>(in[at])) |
                              static_cast<uint32_t>(static_cast<unsigned char>(in[at + 1])) << 8 |
                              static_cast<uint32_t>(static_cast<unsigned char>(in[at + 2])) << 16 |
                              static_cast<uint32_t>(static_cast<unsigned char>(in[at + 3])) << 24;
        const size_t nlen = static_cast<unsigned char>(in[at + 5]);
        const size_t vlen = static_cast<size_t>(static_cast<unsigned char>(in[at + 6])) |
                            static_cast<size_t>(static_cast<unsigned char>(in[at + 7])) << 8;
        if (nlen == 0 || in.size() - at - 8 < nlen + 1 + vlen)
            return false;
        std::string name(in.substr(at + 8, nlen));
        out.emplace_back(std::move(name), std::string(in.substr(at + 8 + nlen + 1, vlen)));
        if (next == 0)
            return true;
        if (next % 4 || next < 8 + nlen + 1 + vlen || in.size() - at <= next)
            return false;
        at += next;
    }
}

// The least room an information class is answered in: the structure as Windows declares it, its variable name's first
// character included and padded to the structure's alignment (FILE_NAME_INFORMATION 8, FILE_ALL_INFORMATION 104,
// FILE_STREAM_INFORMATION 32, FILE_FS_VOLUME_INFORMATION 24, FILE_FS_ATTRIBUTE_INFORMATION 16, as smbtorture's
// getinfo buffercheck measured Windows); the whole answer for a class without a name or list.
size_t fixed_part(uint8_t type, uint8_t info_class, size_t whole)
{
    if (type == info_file)
        switch (info_class)
        {
            case fi_name: case fi_alternate_name: case fi_normalized_name: return 8;
            case fi_all:                          return 104;
            case fi_stream:                       return 32;
            case fi_full_ea:                      return 0;
            default:                              return whole;
        }
    if (type == info_filesystem)
        switch (info_class)
        {
            case fs_volume:    return 24;
            case fs_attribute: return 16;
            default:           return whole;
        }
    return 0;
}

bool same_name(std::string_view a, std::string_view b)
{
    std::string fa, fb;
    return unicode::fold(a, fa) && unicode::fold(b, fb) && fa == fb;
}

}   // namespace

connection::connection(const server_config& cfg, fs::backing& store, std::string peer, send_fn send,
                       std::function<uint64_t()> now)
    : m_cfg(cfg), m_store(store), m_peer(std::move(peer)), m_send(std::move(send)), m_now(std::move(now)),
      m_sid_names(cfg.sid_names ? cfg.sid_names : std::make_shared<rpc::sid_names>())
{
    m_born_ms = m_now() / 10000;
    if (m_cfg.sessions)
        m_order = ++m_cfg.sessions->made;
    m_lock_watch = std::make_shared<std::function<void()>>([this]() { retry_locks(); });
    m_store.watch_locks(m_lock_watch);
}

connection::~connection()
{
    *m_alive = false;
    if (m_cfg.sessions)
        std::erase_if(m_cfg.sessions->by_id, [this](const auto& p) { return p.second == this; });
}

uint32_t connection::status_of(fs::fs_err e) const
{
    switch (e)
    {
        case fs::fs_err::ok:            return status::success;
        case fs::fs_err::not_found:     return status::object_name_not_found;
        case fs::fs_err::exists:        return status::object_name_collision;
        case fs::fs_err::not_dir:       return status::not_a_directory;
        case fs::fs_err::is_dir:        return status::file_is_a_directory;
        case fs::fs_err::not_empty:     return status::directory_not_empty;
        case fs::fs_err::access:        return status::access_denied;
        case fs::fs_err::sharing:       return status::sharing_violation;
        case fs::fs_err::lock_conflict: return status::file_lock_conflict;
        case fs::fs_err::name_invalid:
        case fs::fs_err::too_long:      return status::object_name_invalid;
        case fs::fs_err::no_space:
        case fs::fs_err::quota:         return status::disk_full;
        case fs::fs_err::stale:         return status::file_closed;
        case fs::fs_err::read_only:     return status::media_write_protected;
        case fs::fs_err::not_supported: return status::not_supported;
        case fs::fs_err::cross_share:   return status::not_same_device;
        case fs::fs_err::busy:          return status::insufficient_resources;
        case fs::fs_err::not_locked:    return status::range_not_locked;
        case fs::fs_err::lease_elsewhere: return status::invalid_parameter;
        case fs::fs_err::too_large:     return status::file_too_large;
        case fs::fs_err::delete_pending: return status::delete_pending;
        case fs::fs_err::forced_closed: return status::file_forced_closed;
        case fs::fs_err::virus:         return status::virus_infected;
        // An I/O that failed is the client's EIO, never a refusal it would read as a missing right.
        case fs::fs_err::io:            return status::unexpected_io_error;
        default:                        return status::access_denied;
    }
}

file_basics connection::basics_of(const fs::node& n) const
{
    file_basics b;
    const uint64_t t = fs::filetime_of_ms(n.mtime_ms) + n.mtime_sub_ns / 100;
    // The times and attributes a client set (FileBasicInformation, WebDAV's Win32 properties), else the object's time;
    // the last write is the one a client set (x-amz-meta-mtime) or the bytes' own (share_P76 6.1, Zeiten).
    b.last_write  = t;
    // A time before 1601 (NFS's, SFTP's) is 1601 here, the first a FILETIME of SMB's has.
    const auto ft_of = [&n, t](uint8_t bit, int64_t ft) -> uint64_t
    {
        return !(n.times_set & bit) ? t : ft < 0 ? 0 : static_cast<uint64_t>(ft);
    };
    b.creation    = ft_of(fs::time_created, n.created_ft);
    b.last_access = ft_of(fs::time_accessed, n.accessed_ft);
    b.change      = ft_of(fs::time_changed, n.changed_ft);
    b.end_of_file = n.directory ? 0 : n.size;
    b.allocation  = n.directory ? 0 : (n.size + 4095) & ~uint64_t{4095};
    if (n.has_attrs)
    {
        // A folder is one whatever was set; a file with no attribute is NORMAL (0x80), which Windows writes as such.
        b.attributes = (n.attrs & ~uint32_t{attr_directory}) | (n.directory ? attr_directory : 0);
        if (!b.attributes)
            b.attributes = n.directory ? attr_directory : 0x80;
    }
    else
        b.attributes = n.directory ? attr_directory : attr_archive;
    if (!n.link.empty())
        b.attributes = (b.attributes & ~uint32_t{0x80}) | attr_reparse_point;
    return b;
}

bool connection::posix_asked(const create_req& q) const
{
    return m_posix && std::any_of(q.contexts.begin(), q.contexts.end(),
                                  [](const create_context& c) { return c.name == posix_guid && c.data.size() >= 4; });
}

fs::fs_err connection::posix_path(std::string_view name, std::string& out)
{
    out.clear();
    for (const char ch : name)
    {
        // cifs with -o posix sends "d/f" for a file in a folder (xfstests' every case made one in a folder of its
        // own, and each was refused as an invalid name).
        if (ch == '\0')
            return fs::fs_err::name_invalid;
        out += ch == '\\' ? '/' : ch;
    }
    return fs::fs_err::ok;
}

info_entry connection::entry_of(const open& o) const
{
    info_entry e;
    // A POSIX open's names are as written; the others as SFM writes them for Windows.
    e.name      = o.posix ? std::string(fs::leaf(o.key)) : fs::windows_name(fs::leaf(o.key));
    e.basics    = basics_of(o.n);
    e.reparse_tag = o.n.link.empty() ? 0 : reparse_tag_symlink;
    if (!o.directory && (o.staging || (o.handle && o.handle->staged_size(e.basics.end_of_file))))
    {
        if (o.staging)
            e.basics.end_of_file = o.staging->size();
        e.basics.allocation  = (e.basics.end_of_file + 4095) & ~uint64_t{4095};
    }
    // What the open was said to take, as its CREATE answered (smbtorture smb2.create.open).
    if (!o.directory)
        e.basics.allocation = std::max(e.basics.allocation, o.allocation);
    e.file_id        = o.n.file_id ? o.n.file_id : o.id.volatile_id | 1;
    e.position       = o.position;
    e.directory      = o.directory;
    // The mode says what its user may do, as the listing's does -- not what this open asked for (a stat opens to read).
    const fs::share* osh = share_of(o);
    const auto ss = m_sessions.find(o.session);
    const bool ro = !osh || osh->read_only || (ss != m_sessions.end() && ss->second.who.guest && !osh->guest_writes);
    e.posix_mode     = o.n.has_posix ? o.n.mode & 07777
                       : o.directory ? (ro ? 0555 : 0755) : (ro ? 0444 : 0644);
    e.uid            = o.n.has_posix ? o.n.uid : o.posix_uid;
    e.gid            = o.n.has_posix ? o.n.gid : o.posix_gid;
    e.delete_pending = o.delete_on_close;
    // The access the open was granted (FileAccessInformation, MS-FSCC 2.4.1): what it asked, generic rights as the
    // file rights they stand for, MAXIMUM_ALLOWED as what the share lets it do (smbtorture smb2.getinfo.granted).
    uint32_t granted = o.access & 0x01FF01FFu;
    if (o.access & 0x80000000u)
        granted |= 0x00120089u;   // GENERIC_READ
    if (o.access & 0x40000000u)
        granted |= 0x00120116u;   // GENERIC_WRITE
    if (o.access & 0x20000000u)
        granted |= 0x001200A0u;   // GENERIC_EXECUTE
    if (o.access & 0x10000000u)
        granted |= 0x001F01FFu;   // GENERIC_ALL
    if (o.access & access_maximum)
        granted |= o.writable ? access_all : access_read;
    e.access         = granted;
    return e;
}

connection::open* connection::open_of(uint64_t vid)
{
    const auto it = m_opens.find(vid);
    return it == m_opens.end() ? nullptr : &it->second;
}

const fs::share* connection::share_of(const open& o) const
{
    const auto s = m_sessions.find(o.session);
    if (s == m_sessions.end())
        return nullptr;
    const auto t = s->second.trees.find(o.tree);
    return t == s->second.trees.end() ? nullptr : &t->second.share;
}

fs::who connection::who_of(const open& o)
{
    const auto s = m_sessions.find(o.session);
    fs::who w = s == m_sessions.end() ? fs::who{} : s->second.who;
    // A v2 lease's ParentLeaseKey (SMB2_LEASE_FLAG_PARENT_LEASE_KEY_SET) names the client's lease of the folder.
    if (o.leased && o.lease.v2 && (o.lease.flags & lease_flag_parent_key))
    {
        w.parent_lease.assign(reinterpret_cast<const char*>(m_offer.client_guid.data()), 16);
        w.parent_lease.append(reinterpret_cast<const char*>(o.lease.parent.data()), 16);
    }
    return w;
}

connection::open* connection::find_open(const std::shared_ptr<work>& w, const file_id& id, uint64_t session_id,
                                        uint32_t tree_id)
{
    // A related request names the file the one before it opened, whatever FileId it carries (MS-SMB2 3.3.5.2.7.2:
    // the server MUST use the previous operation's; smbtorture smb2.compound_async.getinfo_middle sends {~0, 0}).
    const file_id want = (w->related && w->last_id != related_id) || id == related_id ? w->last_id : id;
    open* o = open_of(want.volatile_id);
    if (!o || o->id.persistent != want.persistent || o->session != session_id || o->tree != tree_id)
        return nullptr;
    return o;
}

// ─── Frames ─────────────────────────────────────────────────────────────────

void connection::deliver(std::string frame)
{
    if (m_ended)
        return;
    // Within a take of this connection's own frames the answer goes with the rest of what is read; a channel's take
    // or later, pushed.
    ((m_in_take && m_take_channel == 0) || !m_push ? m_send : m_push)(std::move(frame));
}

void connection::keep_open(open o)
{
    // One whose session or tree ended while the store made it is not kept: no request could reach or close it.
    const auto s = m_sessions.find(o.session);
    if (s == m_sessions.end() || !s->second.trees.contains(o.tree))
        return;
    ++s->second.opens;
    index_lease(o);
    // A file with no creation time kept has the time it shows now as it, for as long as this open lasts: its writes
    // move the last write time alone (smbtorture smb2.streams.attributes2; the staging keeps it for the commit).
    if (!o.directory && !o.pipe && !(o.n.times_set & fs::time_created))
    {
        o.n.created_ft = static_cast<int64_t>(fs::filetime_of_ms(o.n.mtime_ms) + o.n.mtime_sub_ns / 100);
        o.n.times_set |= fs::time_created;
    }
    m_opens.emplace(o.id.volatile_id, std::move(o));
}

namespace
{
std::string lease_index_key(const lease_ctx& l)
{
    return std::string(reinterpret_cast<const char*>(l.key.data()), l.key.size());
}
}   // namespace

void connection::index_lease(const open& o)
{
    if (o.leased)
        m_lease_opens[lease_index_key(o.lease)].push_back(o.id.volatile_id);
}

void connection::unindex_lease(const open& o)
{
    if (!o.leased)
        return;
    const auto it = m_lease_opens.find(lease_index_key(o.lease));
    if (it == m_lease_opens.end())
        return;
    std::erase(it->second, o.id.volatile_id);
    if (it->second.empty())
        m_lease_opens.erase(it);
}

bool connection::stream_room(uint64_t more) const
{
    uint64_t held = 0;
    for (const auto& [vid, o] : m_opens)
        held += o.stream_bytes.size();
    return more <= max_stream_bytes_held && held <= max_stream_bytes_held - more;
}

void connection::drop_open(uint64_t vid)
{
    const auto it = m_opens.find(vid);
    if (it == m_opens.end())
        return;
    // A persistent open closed is no longer kept for the next worker.
    if (it->second.persistent && m_cfg.durable && m_cfg.durable->persistent.erase(it->second.id.persistent))
        m_cfg.durable->persistent_dirty = true;
    if (const auto s = m_sessions.find(it->second.session); s != m_sessions.end() && s->second.opens)
        --s->second.opens;
    unindex_lease(it->second);
    m_opens.erase(it);
}

bool connection::starts_work(uint16_t command)
{
    switch (static_cast<cmd>(command))
    {
        case cmd::session_setup:
        case cmd::tree_connect:
        case cmd::create:
        case cmd::read:
        case cmd::write:
        case cmd::flush:
        case cmd::lock:
        case cmd::ioctl:
        case cmd::query_directory:
        case cmd::change_notify:
        case cmd::query_info:
        case cmd::set_info:
            return true;
        default:
            return false;
    }
}

void connection::resume_gated()
{
    while (!m_gated.empty() && !m_ended)
    {
        if (m_gate.closed())
        {
            if (!m_gate_asked)
            {
                m_gate_asked = true;
                auto alive = m_alive;
                m_gate.when_open([this, alive]()
                {
                    if (!*alive)
                        return;
                    m_gate_asked = false;
                    resume_gated();
                });
            }
            return;
        }
        auto w = std::move(m_gated.front());
        m_gated.pop_front();
        next(w);
    }
}

void connection::end()
{
    if (m_ended)
        return;
    // The empty frame may free this connection, so it is ended first and sends through a copy of its sender.
    auto send = (m_in_take && m_take_channel == 0) || !m_push ? m_send : m_push;
    m_ended = true;
    send({});
}

bool connection::consume(uint32_t channel, uint64_t mid, uint16_t charge)
{
    // Each channel has the window of its own connection (MS-SMB2 3.3.1.1: Connection.CommandSequenceWindow).
    const auto ch = channel ? m_channels.find(channel) : m_channels.end();
    if (channel && ch == m_channels.end())
        return false;
    uint64_t& low = channel ? ch->second.seq_low : m_seq_low;
    uint64_t& high = channel ? ch->second.seq_high : m_seq_high;
    std::deque<bool>& used = channel ? ch->second.seq_used : m_seq_used;
    const uint64_t n = std::max<uint16_t>(charge, 1);
    if (mid < low || mid >= high || n > high - mid)
        return false;
    const size_t at = static_cast<size_t>(mid - low);
    for (size_t i = 0; i < n; ++i)
        if (used[at + i])
            return false;
    for (size_t i = 0; i < n; ++i)
        used[at + i] = true;
    while (!used.empty() && used.front())
    {
        used.pop_front();
        ++low;
    }
    return true;
}

uint16_t connection::grant(uint32_t channel, uint16_t asked)
{
    const auto ch = channel ? m_channels.find(channel) : m_channels.end();
    if (channel && ch == m_channels.end())
        return 0;
    uint64_t& low = channel ? ch->second.seq_low : m_seq_low;
    uint64_t& high = channel ? ch->second.seq_high : m_seq_high;
    std::deque<bool>& used = channel ? ch->second.seq_used : m_seq_used;
    const uint64_t room = credits_window - (high - low);
    // As many as asked, up to what keeps the window within credits_window, as Windows and Samba grant them (smbtorture
    // smb2.credits asks 8192 in one SESSION_SETUP).
    const auto g = static_cast<uint16_t>(std::min<uint64_t>({std::max<uint16_t>(asked, 1), room, uint64_t{0xffff}}));
    high += g;
    used.resize(static_cast<size_t>(high - low), false);
    return g;
}

// ─── Channels (multichannel) ────────────────────────────────────────────────

uint32_t connection::add_channel(std::shared_ptr<connection> origin, send_fn send, send_fn push,
                                 std::function<void()> idle, uint64_t session, std::string signing_key,
                                 uint64_t seq_low, uint64_t seq_high, std::deque<bool> seq_used)
{
    const uint32_t id = m_next_channel++;
    channel_state c;
    c.origin = std::move(origin);
    c.send = std::move(send);
    c.push = std::move(push);
    c.idle = std::move(idle);
    c.session = session;
    c.signing = std::move(signing_key);
    c.seq_low = seq_low;
    c.seq_high = seq_high;
    c.seq_used = std::move(seq_used);
    m_channels.emplace(id, std::move(c));
    return id;
}

void connection::take_on(uint32_t channel, std::string frame, size_t off)
{
    if (!m_channels.contains(channel))
        return;
    const uint32_t was = m_take_channel;
    m_take_channel = channel;
    take(std::move(frame), off);
    m_take_channel = was;
}

void connection::channel_gone(uint32_t channel)
{
    m_channels.erase(channel);
    if (m_channels.empty() && !m_primary_alive)
        closing();
}

bool connection::primary_gone()
{
    m_primary_alive = false;
    return !m_channels.empty();
}

void connection::deliver_on(uint32_t channel, std::string frame)
{
    if (!channel)
    {
        if (m_primary_alive)
            deliver(std::move(frame));
        return;
    }
    const auto ch = m_channels.find(channel);
    if (ch == m_channels.end())
        return;
    // An empty frame ends that channel's connection alone.
    (m_in_take && m_take_channel == channel ? ch->second.send : ch->second.push)(std::move(frame));
}

void connection::push_any(std::string frame)
{
    if (m_primary_alive)
    {
        (m_push ? m_push : m_send)(std::move(frame));
        return;
    }
    if (!m_channels.empty())
        m_channels.begin()->second.push(std::move(frame));
}

const std::string& connection::signing_key(uint32_t channel, uint64_t session) const
{
    if (channel)
        if (const auto ch = m_channels.find(channel); ch != m_channels.end() && ch->second.session == session)
            return ch->second.signing;
    static const std::string none;
    const auto s = m_sessions.find(session);
    return s == m_sessions.end() ? none : s->second.keys.signing;
}

void connection::notify_idle()
{
    // A hook serves its connection's next frames, which may end a channel: this one kept (where a shared_ptr owns
    // it), the channels found by id.
    const auto self = weak_from_this().lock();
    if (m_idle && m_primary_alive)
        m_idle();
    for (auto it = m_channels.begin(); it != m_channels.end();)
    {
        const uint32_t id = it->first;
        if (it->second.idle)
        {
            // The hook's own entry may go while it runs.
            const std::function<void()> hook = it->second.idle;
            hook();
        }
        it = m_channels.upper_bound(id);
    }
}

connection* connection::holder_of(uint64_t sid) const
{
    if (!m_cfg.sessions)
        return nullptr;
    const auto it = m_cfg.sessions->by_id.find(sid);
    if (it == m_cfg.sessions->by_id.end())
        return nullptr;
    const auto s = it->second->m_sessions.find(sid);
    return s != it->second->m_sessions.end() && s->second.valid && !s->second.guest ? it->second : nullptr;
}

bool connection::signed_by_holder(uint64_t sid, std::string_view msg) const
{
    const connection* holder = holder_of(sid);
    if (!holder || holder == this)
        return false;
    const auto s = holder->m_sessions.find(sid);
    return s != holder->m_sessions.end() && !s->second.keys.signing.empty() &&
           signature_holds(holder->m_dialect, holder->m_signing, s->second.keys.signing, msg);
}

// A parked open hears from shard 0's table only that it is closed for another client's open of its application
// instance (a lease break finds nobody to tell): its entry goes and it is let go of as its time running out would.
void connection::sink_parked(const std::shared_ptr<open>& o, const std::shared_ptr<durable_table>& table)
{
    if (!o || !o->handle)
        return;
    std::weak_ptr<durable_table> weak = table;
    // A break to an open whose client is away cannot be acknowledged: the open is over, and its reconnect finds none
    // (MS-SMB2 3.3.4.6/3.3.4.7; smbtorture smb2.durable-open.open2-lease, durable-v2-open.purge-disconnected-*).
    // A persistent one is kept through it, as it is kept through its server's restart: only a forced break ends it.
    o->handle->on_break([weak, id = o->id.persistent, kept = o->persistent](const fs::lease_break& b)
    {
        auto t = weak.lock();
        if (!t || (kept && !b.forced))
            return;
        const auto it = t->parked.find(id);
        if (it == t->parked.end())
            return;
        auto release = std::move(it->second.release);
        t->parked.erase(it);
        if (release)
            release();
    });
    if (o->app_id.empty())
        return;
    // Asked to commit what it wrote (before another client's open of its instance is answered): its staging made the
    // file now, as its release would.
    std::weak_ptr<open> wo = o;
    o->handle->on_flush([wo](std::function<void()> done)
    {
        auto p = wo.lock();
        if (p && p->parked_commit)
        {
            p->parked_commit->push_back(std::move(done));
            return;
        }
        if (!p || !p->staging || !p->dirty)
        {
            done();
            return;
        }
        p->dirty = false;
        p->staging->commit([done](fs::fs_err) { done(); });
    });
}

void connection::close_by_server(uint64_t vid)
{
    const auto it = m_opens.find(vid);
    if (it == m_opens.end())
        return;
    const holding_after hold(*this);
    end_waiting(hold, [vid](const waiting& p) { return p.notify && p.vid == vid; }, status::notify_cleanup);
    end_waiting(hold, [vid](const waiting& p) { return p.pipe_read && p.vid == vid; }, status::pipe_broken);
    end_waiting(hold, [vid](const waiting& p) { return p.vid == vid; }, status::file_closed);
    let_go(it->second);
    drop_open(vid);
}

bool connection::channel_sequence_holds(open& o, const header& h) const
{
    if (m_dialect < dialect_300)
        return true;
    const auto seq = static_cast<uint16_t>(h.status & 0xFFFF);
    const auto ahead = static_cast<uint16_t>(seq - o.channel_seq);
    if (ahead == 0)
        return true;
    if (ahead <= 0x7FFF)
    {
        o.channel_seq = seq;
        return true;
    }
    return false;
}

void connection::persist(const open& o)
{
    if (!o.persistent || !m_cfg.durable)
        return;
    open_record rec;
    rec.id = o.id.persistent;
    rec.user = o.persist_user;
    rec.create_guid = o.create_guid;
    rec.share = o.persist_share;
    rec.key = o.key;
    rec.writable = o.writable;
    rec.access = o.access;
    rec.share_access = o.share_access;
    rec.fs_lease_key = o.fs_lease_key;
    rec.lease_key.assign(reinterpret_cast<const char*>(o.lease.key.data()), o.leased ? 16 : 0);
    rec.lease_v2 = o.lease_v2;
    rec.leased = o.leased;
    rec.oplock = o.oplock;
    rec.cached = o.cached;
    rec.durable_ms = o.durable_ms;
    rec.locks = o.held;
    rec.client_guid = o.client_guid;
    m_cfg.durable->persistent[o.id.persistent] = persistent_line(rec);
    m_cfg.durable->persistent_dirty = true;
}

void connection::track_locks(open& o, const std::vector<fs::range_req>& ranges, bool unlock)
{
    // Every open knows the ranges it holds (a durable one with locks and no write caching is not kept); a
    // persistent one's are written down too.
    for (const fs::range_req& r : ranges)
        if (!unlock)
            o.held.push_back(r);
        else if (const auto it = std::find_if(o.held.begin(), o.held.end(), [&r](const fs::range_req& h)
                                              { return h.off == r.off && h.len == r.len; });
                 it != o.held.end())
            o.held.erase(it);
    if (o.persistent)
        persist(o);
}

void connection::finish_binding()
{
    m_bind_due = false;
    const auto it = m_sessions.find(m_bind_sid);
    connection* primary = holder_of(m_bind_sid);
    if (it == m_sessions.end() || !primary || primary == this || m_ended)
        return;
    // This connection is a channel of the session's from now on: its window goes with it, and its session entry was
    // only the binding's.
    const uint32_t id = primary->add_channel(weak_from_this().lock(), m_send, m_push, m_idle, m_bind_sid,
                                             std::move(m_bind_key), m_seq_low, m_seq_high, m_seq_used);
    m_sessions.erase(it);
    if (m_cfg.counters)
        ++m_cfg.counters->channels_bound;
    if (m_on_bound)
        m_on_bound(primary->shared_from_this(), id);
}

void connection::take(std::string frame, size_t off)
{
    if (m_ended)
        return;
    m_in_take = true;
    struct leave
    {
        bool& flag;
        ~leave() { flag = false; }
    } left{m_in_take};
    auto w = std::make_shared<work>();
    w->channel = m_take_channel;
    w->buf = std::make_shared<std::string>(std::move(frame));
    w->frame = std::string_view(*w->buf).substr(std::min(off, w->buf->size()));
    auto a = std::make_shared<arrival>();
    a->w = std::move(w);
    m_arrivals.push_back(a);
    // A large frame's AES (a WRITE's MiB opened or its signature checked) runs on the hash pool where the process has
    // cores beside its loops, so a shard serving SMB writes still answers its other clients (an S3 PUT waited 4 ms).
    a->ready = !check_off_loop(a);
    take_arrived();
}

bool connection::check_off_loop(const std::shared_ptr<arrival>& a)
{
    work& w = *a->w;
    if (!m_check_offload || w.frame.size() < offload_min)
        return false;
    uint64_t sid = 0;
    auto job = std::make_shared<crypt_job>();
    if (transform_session(w.frame, sid))
    {
        const auto s = m_sessions.find(sid);
        if (s == m_sessions.end() || !s->second.valid)
            return false;
        job->seal = true;
        job->cipher = m_cipher ? m_cipher : cipher_aes128_ccm;
        job->key = s->second.keys.decrypt;
    }
    else
    {
        // Each message's session as next() takes it (a related one its predecessor's), and its signing key now.
        std::vector<std::string_view> parts;
        if (!split_compound(w.frame, parts) || parts.empty())
            return false;
        w.sig.assign(parts.size(), -1);
        w.sig_key.assign(parts.size(), {});
        uint64_t last = 0;
        bool any = false;
        for (size_t i = 0; i < parts.size(); ++i)
        {
            header h;
            if (!parse_header(parts[i], h))
                break;
            if ((h.flags & flag_related) && (!h.session_id || h.session_id == ~uint64_t{0}))
                h.session_id = last;
            last = h.session_id;
            const auto s = m_sessions.find(h.session_id);
            if (s == m_sessions.end() || !s->second.valid || s->second.guest || s->second.keys.signing.empty())
                continue;
            // A channel's frames with the channel's own key (MS-SMB2 3.3.5.2.4), as next() checks them.
            w.sig_key[i] = signing_key(w.channel, h.session_id);
            any = true;
        }
        if (!any)
        {
            w.sig.clear();
            w.sig_key.clear();
            return false;
        }
    }
    const uint16_t dialect = m_dialect, signing = m_signing;
    auto alive = m_alive;
    auto wp = a->w;
    auto opened = std::make_shared<bool>(false);
    m_check_offload([job, wp, opened, dialect, signing]()
    {
        work& x = *wp;
        if (job->seal)
        {
            char* at = x.buf->data() + (x.frame.data() - x.buf->data());
            *opened = open_in_place(job->cipher, job->key, at, x.frame.size());
            return;
        }
        std::vector<std::string_view> parts;
        if (!split_compound(x.frame, parts))
            return;
        for (size_t i = 0; i < parts.size() && i < x.sig.size(); ++i)
            if (!x.sig_key[i].empty())
                x.sig[i] = signature_holds(dialect, signing, x.sig_key[i], parts[i]) ? 1 : 0;
    }, [this, alive, a, job, opened]()
    {
        if (!*alive)
            return;
        a->ready = true;
        a->opened = job->seal;
        a->bad = job->seal && !*opened;
        take_arrived();
        // What waited for the frames under way to drop below the bound may read again.
        if (!busy())
            notify_idle();
    });
    return true;
}

void connection::take_arrived()
{
    while (!m_arrivals.empty() && m_arrivals.front()->ready && !m_ended)
    {
        const auto a = std::move(m_arrivals.front());
        m_arrivals.pop_front();
        if (a->bad)
        {
            // A frame that cannot be opened cannot be answered; the connection (the channel) is over.
            deliver_on(a->w->channel, {});
            return;
        }
        proceed(a->w, a->opened);
    }
}

void connection::proceed(const std::shared_ptr<work>& w, bool opened)
{
    // A sealed frame is opened with the key of the session it names, where it lies, and its answer is sealed for it.
    uint64_t sid = 0;
    if (transform_session(w->frame, sid))
    {
        const auto s = m_sessions.find(sid);
        if (const uint16_t c = cipher(); m_cfg.counters && c < m_cfg.counters->sealed_in.size() &&
                                         w->frame.size() > transform_size)
            m_cfg.counters->sealed_in[c] += w->frame.size() - transform_size;
        char* at = w->buf->data() + (w->frame.data() - w->buf->data());
        if (s == m_sessions.end() || !s->second.valid ||
            (!opened && !open_in_place(m_cipher ? m_cipher : cipher_aes128_ccm, s->second.keys.decrypt, at, w->frame.size())))
        {
            // A frame that cannot be opened cannot be answered; the connection is over.
            deliver_on(w->channel, {});
            return;
        }
        w->sealed = true;
        w->sealed_session = sid;
        w->frame.remove_prefix(transform_size);
        // A client that seals what it sends is sent what the server begins (a lease's break) sealed too.
        s->second.client_seals = true;
    }
    if (is_compressed(w->frame))
    {
        // Opened where it is taken, unsealed first and its signature checked after (MS-SMB2 3.3.5.2.1); one inside
        // another, or sealed inside, is no message.
        auto opened = std::make_shared<std::string>();
        uint64_t inner = 0;
        if (m_compression.empty() ||
            !open_compressed(w->frame, m_compression, m_compression_chained, max_frame, *opened) ||
            is_compressed(*opened) || transform_session(*opened, inner))
        {
            deliver_on(w->channel, {});
            return;
        }
        w->buf = std::move(opened);
        w->frame = *w->buf;
        if (m_cfg.counters)
            ++m_cfg.counters->compressed_in;
    }
    if (const smb1_offer o = smb1_negotiate(w->frame); o != smb1_offer::none && !m_negotiated)
    {
        // It is message 0, as an SMB2 NEGOTIATE would be (MS-SMB2 3.3.5.3.1).
        if (!consume(0, 0, 1))
        {
            end();
            return;
        }
        ++m_inflight;
        w->barrier = true;
        m_barrier = true;
        do_smb1_negotiate(o == smb1_offer::smb2_any, [this, w](uint32_t, answer_body msg)
        {
            w->answers.push_back(std::move(msg.bytes));
            finish(w);
        });
        return;
    }
    if (!split_compound(w->frame, w->parts) || w->parts.empty())
    {
        deliver_on(w->channel, {});
        return;
    }
    for (const std::string_view part : w->parts)
    {
        header h;
        if (!parse_header(part, h))
            continue;
        const auto c = static_cast<cmd>(h.command);
        w->barrier = w->barrier || c == cmd::negotiate || c == cmd::session_setup || c == cmd::logoff ||
                     c == cmd::tree_connect || c == cmd::tree_disconnect;
    }
    // One that changes the connection waits for the frames before it, taking no more meanwhile.
    if (w->barrier && m_inflight > 0)
    {
        m_barrier = true;
        m_barrier_next = w;
        return;
    }
    start(w);
}

void connection::start(const std::shared_ptr<work>& w)
{
    ++m_inflight;
    if (w->barrier)
        m_barrier = true;
    next(w);
}

void connection::next(const std::shared_ptr<work>& w)
{
    if (w->at == w->parts.size())
    {
        finish(w);
        return;
    }
    const std::string_view msg = w->parts[w->at];
    header h;
    if (!parse_header(msg, h))
    {
        finish(w);
        return;
    }
    // A related message takes the session and tree its predecessor named. An unrelated one names no file by the
    // related FileId (all ones): it is no open of its own, FILE_CLOSED.
    const bool related = h.flags & flag_related;
    if (related)
    {
        if (!h.session_id || h.session_id == ~uint64_t{0})
            h.session_id = w->last_session;
        if (!h.tree_id || h.tree_id == ~uint32_t{0})
            h.tree_id = w->last_tree;
    }
    else
        w->last_id = related_id;
    w->related = related;
    w->last_session = h.session_id;
    w->last_tree    = h.tree_id;
    // Work against the store waits while the listener's connections have as much under way as the store can ask its
    // shards (backpressure: the client is answered later, never refused); its message id is taken when it goes on.
    const bool gated = starts_work(h.command) && m_gate.closed;
    if (gated && !m_ended && m_gate.closed())
    {
        m_gated.push_back(w);
        if (!m_gate_asked)
        {
            m_gate_asked = true;
            auto alive = m_alive;
            m_gate.when_open([this, alive]()
            {
                if (!*alive)
                    return;
                m_gate_asked = false;
                resume_gated();
            });
        }
        return;
    }
    // Each message id is taken once and only from those granted, so a recorded request cannot be played again
    // (MS-SMB2 3.3.5.2.3); a CANCEL takes none.
    if (m_ended || (h.command != static_cast<uint16_t>(cmd::cancel) && !consume(w->channel, h.message_id, h.credit_charge)))
    {
        // A channel that breaks the rules ends alone.
        if (w->channel)
            deliver_on(w->channel, {});
        else
            end();
        finish(w);
        return;
    }
    // A related message where there is nothing to relate to: the first of its frame, after a message whose session
    // was not found, or after a CREATE that failed (its status, so the client learns why).
    if (related && h.command != static_cast<uint16_t>(cmd::cancel))
    {
        if (w->at == 0)
            w->chain_err = status::invalid_parameter;
        const uint32_t err = w->at == 0 || w->session_failed ? status::invalid_parameter : w->chain_err;
        if (err)
        {
            answer(w, h, err, {});
            ++w->at;
            next(w);
            return;
        }
    }
    // A multi-credit request pays for its size in 64 KiB units (MS-SMB2 3.3.5.2.5).
    if (const uint64_t size = charged_payload(msg);
        size > 65536 && (m_dialect == dialect_202 || uint64_t{std::max<uint16_t>(h.credit_charge, 1)} < 1 + (size - 1) / 65536))
    {
        answer(w, h, status::invalid_parameter, {});
        ++w->at;
        next(w);
        return;
    }
    auto alive = m_alive;
    if (gated)
        m_gate.count(+1);
    dispatch(w, h, msg, [this, alive, w, h, gated](uint32_t status, answer_body body)
    {
        if (!*alive)
            return;
        if (gated)
            m_gate.count(-1);
        answer(w, h, status, std::move(body));
        ++w->at;
        // An operation gone asynchronous in a related compound holds the ones after it, which depend on it, until it
        // is done (MS-SMB2 3.3.5.2.7.2): the answers so far, its interim among them, go now, and the rest after its
        // final one; answered beside the interim, a kernel's rename compound waits on its CLOSE for good.
        if (status == status::pending && !w->went_async.empty() && w->at < w->parts.size())
        {
            header nh;
            const auto p = m_pending.find(w->went_async.back());
            if (p != m_pending.end() && parse_header(w->parts[w->at], nh) && (nh.flags & flag_related))
            {
                p->second.after = [this, alive, w]()
                {
                    if (!*alive)
                        return;
                    ++m_inflight;
                    next(w);
                };
                finish(w);
                return;
            }
        }
        next(w);
    });
}

void connection::answer(const std::shared_ptr<work>& w, const header& req, uint32_t status, answer_body body)
{
    // CANCEL has no answer.
    if (req.command == static_cast<uint16_t>(cmd::cancel))
        return;
    count_answer(req.command, status);
    if (status != status::pending)
    {
        w->session_failed = status == status::user_session_deleted;
        if (req.command == static_cast<uint16_t>(cmd::create))
            w->chain_err = status == status::success ? 0 : status;
    }
    header h;
    h.command       = req.command;
    h.status        = status;
    h.flags         = flag_response | (req.flags & flag_related);
    h.message_id    = req.message_id;
    h.process_id    = req.process_id;
    h.tree_id       = req.tree_id;
    h.session_id    = req.session_id;
    h.credit_charge = req.credit_charge;
    h.credits       = grant(w->channel, req.credits);
    if (w->made_session)
    {
        h.session_id = w->last_session = w->made_session;
        w->made_session = 0;
    }
    if (w->made_tree)
    {
        h.tree_id = w->last_tree = w->made_tree;
        w->made_tree = 0;
    }
    // The interim answer of a request gone asynchronous names it by its async id, and grants its credits.
    if (status == status::pending && w->async_id)
    {
        h.flags |= flag_async;
        h.async_id = w->async_id;
        w->async_id = 0;
    }
    // A frame's one answer, made with room before it, takes its header there and goes out from where it was made.
    if (body.room >= header_size && w->parts.size() == 1 && w->answers.empty() && body.bytes.size() > body.room)
    {
        std::string head;
        write_header(head, h);
        const size_t at = body.room - header_size;
        std::memcpy(body.bytes.data() + at, head.data(), header_size);
        w->answer_at = at;
        w->answers.push_back(std::move(body.bytes));
        return;
    }
    std::string msg;
    write_header(msg, h);
    if (body.room)
        msg.append(body.bytes, body.room);
    else
        msg += body.bytes.empty() ? build_error() : body.bytes;
    w->answers.push_back(std::move(msg));
}

// The answers as one compound, each 8-byte aligned before the next and signed where its session signs, sealed where the
// frame was, behind its length; empty for none.
std::string connection::framed_joined(work& wk)
{
    work* w = &wk;
    std::string frame;
    // The session whose key signed the frame's answers so far: an answer under one that is not there (a compound's
    // message naming a session gone or never made) is signed with it, as Samba signs it, since the client asked with
    // that session and holds its key (smbtorture smb2.compound.invalid2, signing required).
    uint64_t frame_signer = 0;
    for (size_t i = 0; i < w->answers.size(); ++i)
    {
        std::string& m = w->answers[i];
        // The last answer of a compound is padded to eight bytes as the ones before it are, as Windows sends it
        // (smbtorture smb2.compound.compound-padding: two READs of 3 bytes are 24 bytes of body each); an answer
        // alone in its frame is not.
        if (w->answers.size() > 1)
            while (m.size() % 8)
                m += '\0';
        if (i + 1 < w->answers.size())
        {
            const uint32_t next = static_cast<uint32_t>(m.size());
            for (int k = 0; k < 4; ++k)
                m[20 + static_cast<size_t>(k)] = static_cast<char>((next >> (8 * k)) & 0xff);
        }
        header h;
        const bool parsed = parse_header(m, h);
        if (parsed && h.session_id)
        {
            const auto s = m_sessions.find(h.session_id);
            if (s != m_sessions.end() && s->second.valid && !s->second.guest && !w->sealed)
            {
                sign(m_dialect, m_signing, signing_key(w->channel, h.session_id), m);
                frame_signer = h.session_id;
            }
            // A re-authentication's legs are signed with the key of the session it is of, and so is the answer that
            // ends one that failed (MS-SMB2 3.3.4.1.1: a client of a signed session takes nothing else).
            else if (!w->sealed)
            {
                if (const auto rs = m_reauth_saved.find(h.session_id);
                    rs != m_reauth_saved.end() && !rs->second.keys.signing.empty())
                    sign(m_dialect, m_signing, rs->second.keys.signing, m);
                // A channel binding's legs, before its own key, and the refusal of one or of a sign-in naming a
                // session of another connection: the session's key, which the client checks them with (MS-SMB2
                // 3.3.5.5.2).
                else if (connection* primary = (s != m_sessions.end() && s->second.binding && !s->second.valid) ||
                                                       (s == m_sessions.end() && w->elsewhere == h.session_id)
                                                   ? holder_of(h.session_id) : nullptr;
                         primary && primary != this)
                {
                    // With the session's algorithm too (its connection's dialect and signing), as the client's
                    // key for it is (smbtorture smb2.session.bind_negative_smb3signCtoH*).
                    if (const auto ps = primary->m_sessions.find(h.session_id);
                        ps != primary->m_sessions.end() && !ps->second.keys.signing.empty())
                        sign(primary->m_dialect, primary->m_signing, ps->second.keys.signing, m);
                }
                else if (const auto fk = m_farewell_keys.find(h.session_id); fk != m_farewell_keys.end())
                    sign(m_dialect, m_signing, fk->second, m);
                else if (s == m_sessions.end() && frame_signer)
                    sign(m_dialect, m_signing, signing_key(w->channel, frame_signer), m);
            }
            // 3.1.1's sessions hash every SESSION_SETUP answer short of the last into their keys -- as it is sent,
            // signed when it is, as the client hashes what it took (a binding's legs are signed).
            if (s != m_sessions.end() && h.command == static_cast<uint16_t>(cmd::session_setup) &&
                h.status == status::more_processing_required && m_dialect == dialect_311)
                s->second.preauth = preauth_next(s->second.preauth, m);
        }
        if (parsed && h.command == static_cast<uint16_t>(cmd::negotiate) && m_dialect == dialect_311 && !m_preauth.empty())
            m_preauth = preauth_next(m_preauth, m);
        if (w->answers.size() == 1)
            frame = std::move(m);
        else
            frame += m;
    }
    if (frame.empty())
        return {};
    if (w->sealed)
    {
        const auto s = m_sessions.find(w->sealed_session);
        if (s != m_sessions.end())
            frame = seal_out(w->sealed_session, s->second.keys.encrypt, s->second.nonce, frame);
    }
    std::string out;
    write_frame_length(out, frame.size());
    out += frame;
    return out;
}

// Linux's cifs, opening a sealed frame, drops every answer in it once one is an interim PENDING, and waits for the
// ones before it for good (a folder's rename whose SET_INFO waits for a lease break: xfstests generic/023 with seal).
// Unsealed it takes each answer of a frame alone. So sealed, an interim answer goes in a frame of its own, the answers
// before and after it in theirs, in their order; a compound with none stays one frame.
std::string connection::framed_interims_apart(work& w)
{
    const auto interim = [](const std::string& m)
    {
        header h;
        return parse_header(m, h) && h.status == status::pending && (h.flags & flag_async);
    };
    if (std::none_of(w.answers.begin(), w.answers.end(), interim))
        return framed_joined(w);
    std::vector<std::string> all = std::move(w.answers);
    std::string out;
    w.answers.clear();
    const auto send_run = [this, &w, &out]()
    {
        if (!w.answers.empty())
            out += framed_joined(w);
        w.answers.clear();
    };
    for (std::string& m : all)
    {
        const bool alone = interim(m);
        if (alone)
            send_run();
        w.answers.push_back(std::move(m));
        if (alone)
            send_run();
    }
    send_run();
    return out;
}

// A frame's one answer, made with room before it: signed or sealed where it lies and its length written into the room,
// so it goes out with nothing of it copied.
std::string connection::framed_in_place(work& w)
{
    // Room made without a transform header's for a frame that is sealed: joined after all, so it is sealed.
    if (w.sealed && w.answer_at < 4 + transform_size)
    {
        w.answers.front().erase(0, w.answer_at);
        w.answer_at = 0;
        return framed_joined(w);
    }
    auto job = crypt_of(w);
    job.run();
    return job.done();
}

connection::crypt_job connection::crypt_of(work& w)
{
    crypt_job j;
    j.m = std::move(w.answers.front());
    j.start = w.answer_at;
    j.dialect = m_dialect;
    j.signing = m_signing;
    j.cipher = m_cipher ? m_cipher : cipher_aes128_ccm;
    header h;
    const bool parsed = parse_header(std::string_view(j.m).substr(j.start), h);
    if (w.sealed)
    {
        const auto s = m_sessions.find(w.sealed_session);
        if (s != m_sessions.end() && j.start >= 4 + transform_size)
        {
            j.seal = true;
            j.key = s->second.keys.encrypt;
            j.nonce = ++s->second.nonce;
            j.sid = w.sealed_session;
            if (m_cfg.counters && j.cipher < m_cfg.counters->sealed_out.size())
                m_cfg.counters->sealed_out[j.cipher] += j.m.size() - j.start;
        }
    }
    else if (parsed && h.session_id)
    {
        const auto s = m_sessions.find(h.session_id);
        if (s != m_sessions.end() && s->second.valid && !s->second.guest)
        {
            j.sign = true;
            j.key = signing_key(w.channel, h.session_id);
        }
    }
    if (w.compress)
        j.compress = m_compress_send;
    return j;
}

void connection::crypt_job::run()
{
    if (sign && !seal)
        ::socketley::storage::smb::sign(dialect, signing, key, m.data() + start, m.size() - start);
    // The new message keeps the room the old one had before it.
    if (compress.algorithm)
        compressed = compress_message(m, start, start, compress, read_data_offset);
    if (seal && seal_in_place(cipher, key, nonce, sid, m.data() + start - transform_size, m.data() + start,
                              m.size() - start))
        start -= transform_size;
}

std::string connection::crypt_job::done()
{
    // The room was made for exactly what goes before the message; what is left of it would be sent as bytes.
    if (start < 4)
        return {};
    const size_t len = m.size() - start;
    m[start - 4] = '\0';
    m[start - 3] = static_cast<char>((len >> 16) & 0xff);
    m[start - 2] = static_cast<char>((len >> 8) & 0xff);
    m[start - 1] = static_cast<char>(len & 0xff);
    if (start > 4)
        m.erase(0, start - 4);
    return std::move(m);
}

void connection::finish(const std::shared_ptr<work>& w)
{
    // A large answer is signed or sealed on another thread, so one shard's reads are not bound by one core's AES;
    // the frame is under way until it is sent, which keeps what a client has queued bounded as before.
    if (m_offload && w->answer_at && w->went_async.empty() && !w->barrier && !m_ended &&
        w->answers.front().size() - w->answer_at >= offload_min &&
        !(w->sealed && w->answer_at < 4 + transform_size))
    {
        auto job = std::make_shared<crypt_job>(crypt_of(*w));
        w->answers.clear();
        w->answer_at = 0;
        if (job->seal || job->sign || job->compress.algorithm)
        {
            auto alive = m_alive;
            m_offload([job]() { job->run(); }, [this, alive, job, w]()
            {
                if (!*alive)
                    return;
                if (job->compressed && m_cfg.counters)
                    ++m_cfg.counters->compressed_out;
                w->offloaded = std::make_shared<std::string>(job->done());
                finish(w);
            });
            return;
        }
        w->offloaded = std::make_shared<std::string>(job->done());
    }
    std::string out = w->offloaded ? std::move(*w->offloaded)
                      : w->answer_at ? framed_in_place(*w)
                      : w->sealed && w->answers.size() > 1 ? framed_interims_apart(*w) : framed_joined(*w);
    w->offloaded.reset();
    w->answers.clear();
    w->answer_at = 0;
    --m_inflight;
    if (w->barrier)
        m_barrier = false;
    // A frame that waited for the rest begins once they are done.
    const auto go_on = [this]()
    {
        if (m_barrier_next && m_inflight == 0)
        {
            auto next_w = std::move(m_barrier_next);
            m_barrier_next.reset();
            start(next_w);
        }
        if (!busy())
            notify_idle();
    };
    // A frame of nothing but CANCELs is answered with nothing at all; a frame of no length would break the stream.
    if (out.empty())
    {
        go_on();
        return;
    }
    deliver_on(w->channel, std::move(out));
    // A binding's answer went on this connection: from now on it is a channel of the session's connection.
    if (m_bind_due)
        finish_binding();
    // What went asynchronous in this frame may be answered now its interim answer has gone, and some already were.
    for (const uint64_t aid : w->went_async)
        if (const auto it = m_pending.find(aid); it != m_pending.end())
        {
            it->second.interim_out = true;
            if (it->second.done)
                complete(aid, it->second.done_status, std::move(it->second.done_body));
        }
    go_on();
}

void connection::count_answer(uint16_t command, uint32_t status)
{
    smb_counters* c = m_cfg.counters.get();
    // An interim PENDING is no answer yet; the final one is counted when it comes.
    if (!c || status == 0x00000103)
        return;
    if (command < c->ops.size())
        ++c->ops[command];
    if ((status >> 30) == 3)
        ++c->errors[status];
}

void connection::complete(uint64_t aid, uint32_t st, std::string body)
{
    const auto it = m_pending.find(aid);
    if (it == m_pending.end())
        return;
    // A wait that sent no interim answer is answered as the request it is, in its frame.
    if (it->second.answer_now)
    {
        auto now = std::move(it->second.answer_now);
        m_pending.erase(it);
        now(st, std::move(body));
        return;
    }
    if (it->second.interim_out)
        count_answer(it->second.req.command, st);
    if (!it->second.interim_out)
    {
        it->second.done = true;
        it->second.done_status = st;
        it->second.done_body = std::move(body);
        return;
    }
    const waiting p = std::move(it->second);
    m_pending.erase(it);
    if (m_ended)
        return;
    header h;
    h.command       = p.req.command;
    h.status        = st;
    h.flags         = flag_response | flag_async;
    h.message_id    = p.req.message_id;
    h.async_id      = aid;
    h.session_id    = p.req.session_id;
    h.credit_charge = p.req.credit_charge;
    // Its credits came with the interim answer.
    h.credits       = 0;
    std::string msg;
    write_header(msg, h);
    msg += body.empty() ? build_error() : body;
    const auto s = m_sessions.find(p.req.session_id);
    if (s != m_sessions.end() && s->second.valid)
    {
        if (p.sealed)
            msg = seal_out(p.req.session_id, s->second.keys.encrypt, s->second.nonce, msg);
        else if (!s->second.guest)
            sign(m_dialect, m_signing, signing_key(p.channel, p.req.session_id), msg);
        std::string out;
        write_frame_length(out, msg.size());
        out += msg;
        if (p.channel)
            deliver_on(p.channel, std::move(out));
        else
            (m_push ? m_push : m_send)(std::move(out));
    }
    // The related operations that waited for it go on: once whatever ended it is over, where that holds them back.
    if (p.after)
    {
        if (m_dispatching)
            m_after_due.push_back(p.after);
        else
            p.after();
    }
}

size_t connection::pending_on(uint32_t channel) const
{
    size_t n = 0;
    for (const auto& [aid, p] : m_pending)
        n += p.channel == channel && !p.done;
    return n;
}

void connection::serve_pipe_reads(uint64_t vid)
{
    open* o = open_of(vid);
    while (o && !o->pipe_out.empty())
    {
        // The oldest read of this pipe that waits.
        uint64_t aid = 0;
        for (const auto& [id, p] : m_pending)
            if (p.pipe_read && p.vid == vid && !p.done && (aid == 0 || id < aid))
                aid = id;
        if (aid == 0)
            return;
        const uint32_t len = m_pending.at(aid).read_length;
        const size_t n = std::min<size_t>(len, o->pipe_out.size());
        std::string body = build_read_head(static_cast<uint32_t>(n));
        body.append(o->pipe_out, 0, n);
        o->pipe_out.erase(0, n);
        complete(aid, o->pipe_out.empty() ? status::success : status::buffer_overflow, std::move(body));
        o = open_of(vid);
    }
}

void connection::end_waiting(const holding_after&, const std::function<bool(const waiting&)>& which, uint32_t st)
{
    std::vector<uint64_t> ids;
    for (const auto& [aid, p] : m_pending)
        if (which(p))
            ids.push_back(aid);
    // A CREATE that waited was never opened, which CANCELLED says; a lock's status is the caller's.
    for (const uint64_t aid : ids)
        if (const auto it = m_pending.find(aid); it != m_pending.end())
            complete(aid, it->second.retry ? status::cancelled : st, {});
}

void connection::retry_locks()
{
    std::vector<uint64_t> ids;
    for (const auto& [aid, p] : m_pending)
        if ((!p.ranges.empty() || p.retry) && !p.done)
            ids.push_back(aid);
    for (const uint64_t aid : ids)
    {
        const auto it = m_pending.find(aid);
        if (it == m_pending.end())
            continue;
        waiting& p = it->second;
        if (p.trying)
        {
            p.again = true;
            continue;
        }
        if (p.retry)
        {
            p.trying = true;
            p.again = false;
            const auto fn = p.retry;
            (*fn)(aid);
            continue;
        }
        open* o = open_of(p.vid);
        if (!o || !o->handle)
        {
            complete(aid, status::file_closed, {});
            continue;
        }
        p.trying = true;
        p.again = false;
        auto alive = m_alive;
        o->handle->lock(p.ranges, false, [this, alive, aid](fs::fs_err e)
        {
            if (!*alive)
                return;
            const auto q = m_pending.find(aid);
            if (q == m_pending.end())
                return;
            q->second.trying = false;
            if (e == fs::fs_err::ok)
            {
                if (open* p = open_of(q->second.vid); p && p->handle)
                {
                    p->handle->written();
                    track_locks(*p, q->second.ranges, false);
                    if (q->second.lock_bucket)
                        p->lock_seq[q->second.lock_bucket - 1] = static_cast<uint8_t>(q->second.lock_number + 1);
                }
                complete(aid, status::success, build_empty());
            }
            else if (e != fs::fs_err::lock_conflict)
                complete(aid, status_of(e), {});
            else if (q->second.again)
                retry_locks();
        });
    }
}

void connection::let_go(open& o)
{
    const fs::share* sh = share_of(o);
    if (o.pipe || o.directory || !sh)
        return;
    release(m_store, o, *sh, who_of(o));
}

void connection::release(fs::backing& m_store, open& o, const fs::share& share_ref, const fs::who& who_ref)
{
    const fs::share* sh = &share_ref;
    const auto who_of = [&who_ref](const open&) { return who_ref; };
    // A named stream's open lets go of its entry of the table, and removes its file where the file was to be removed
    // and this was the last open of it or its streams; its own bytes are written below.
    if (!o.stream.empty() && o.handle)
    {
        o.handle->closing([&m_store, who = who_of(o), share = *sh, key = o.key](bool remove_now, bool)
        {
            if (remove_now)
                m_store.remove(who, share, key, false, [](fs::fs_err) {});
        });
        o.handle.reset();
    }
    // As a CLOSE would: removed when it was to be (when this was its last open), its writes made the object
    // otherwise. A staging holds itself through its commit, so neither waits for this connection.
    if (o.handle)
    {
        const auto hd = o.handle;
        const bool doc = o.delete_on_close;
        auto& store = m_store;
        const held<fs::who> who{std::make_shared<const fs::who>(who_ref)};
        const held<fs::share> share{std::make_shared<const fs::share>(*sh)};
        const std::string key = o.key;
        const auto close_it = [hd, doc, &store, who, share, key]()
        {
            hd->closing([doc, &store, who, share, key](bool remove_now, bool kept)
            {
                if (kept ? remove_now : doc)
                    store.remove(who, share, key, false, [](fs::fs_err) {});
            });
        };
        if (doc)
            hd->set_delete_pending(true, [close_it](fs::fs_err) { close_it(); });
        else
            close_it();
        if (doc)
            return;
    }
    else if (!o.stream.empty() && !o.delete_on_close)
    {
        // A stream changed and not flushed is written as the CLOSE would.
        if (o.dirty)
            m_store.write_stream(who_of(o), *sh, o.key, o.stream, o.stream_bytes, false, [](fs::fs_err) {});
        return;
    }
    else if (o.delete_on_close)
    {
        if (!o.stream.empty())
            m_store.write_stream(who_of(o), *sh, o.key, o.stream, {}, true, [](fs::fs_err) {});
        else if (o.recycled)
            m_store.purge(who_of(o), *sh, o.key, [](fs::fs_err) {});
        else
            m_store.remove(who_of(o), *sh, o.key, false, [](fs::fs_err) {});
        return;
    }
    if (!o.dirty)
        return;
    if (o.staging)
    {
        o.staging->commit([](fs::fs_err) {});
        return;
    }
    m_store.stage(who_of(o), *sh, o.key, false, [](fs::fs_err e, std::shared_ptr<fs::staging> st)
    {
        if (e == fs::fs_err::ok && st)
            st->commit([](fs::fs_err) {});
    });
}

void connection::park_or_let_go(open& o, uint64_t now)
{
    // A durable open waits for its client to come back, for its time; then it is let go of as here.
    const fs::share* sh = share_of(o);
    // One that holds byte-range locks under a lease without write caching is not kept: its client cannot have
    // them back as they were (smbtorture smb2.durable-open.lock-noW-lease).
    const bool locked_no_w = o.leased && !(o.cached & fs::cache_write) && !o.held.empty();
    // One to be deleted at its close is kept as any other (its client may come back for it); let go of, by its
    // time or a break, the file goes (smbtorture smb2.durable-open.delete_on_close1/2). A persistent one's line
    // holds no such mark, so it is let go of here.
    if (o.durable && !(o.delete_on_close && o.persistent) && !locked_no_w && sh && m_cfg.durable &&
        m_cfg.durable->parked.size() < durable_table::max_parked)
    {
        durable_table::entry e;
        e.user = who_of(o).user;
        e.create_guid = o.create_guid;
        e.expires_ms = now + o.durable_ms;
        // Its line says until when, so a worker started after this one ends lets it go at the same time.
        if (o.persistent)
            set_deadline(*m_cfg.durable, o.id.persistent, e.expires_ms);
        const fs::share share = *sh;
        const fs::who who = who_of(o);
        // A persistent open's writes are made the file now, so a worker that ends meanwhile loses none of them;
        // a flush asked meanwhile waits for that commit (sink_parked).
        const bool commit_now = o.persistent && o.staging && o.dirty;
        if (commit_now)
            o.dirty = false;
        auto parked = std::make_shared<open>(std::move(o));
        if (commit_now)
        {
            parked->parked_commit = std::make_shared<std::vector<std::function<void()>>>();
            std::weak_ptr<open> wp = parked;
            parked->staging->commit([wp, waiters = parked->parked_commit](fs::fs_err)
            {
                if (auto p = wp.lock())
                    p->parked_commit.reset();
                for (auto& fn : *waiters)
                    fn();
            });
        }
        fs::backing* store = &m_store;
        std::weak_ptr<durable_table> table = m_cfg.durable;
        e.release = [store, parked, share, who, table]()
        {
            if (auto t = table.lock(); t && parked->persistent && t->persistent.erase(parked->id.persistent))
                t->persistent_dirty = true;
            release(*store, *parked, share, who);
        };
        e.open = parked;
        sink_parked(parked, m_cfg.durable);
        m_cfg.durable->parked[parked->id.persistent] = std::move(e);
        return;
    }
    let_go(o);
}

void connection::farewell(uint64_t sid, const std::string& key)
{
    if (key.empty())
        return;
    // The key of a session that ended, which every answer naming it after is signed with; a few at most (the last 16),
    // as sessions end one at a time.
    if (m_farewell_keys.size() >= 16)
        m_farewell_keys.clear();
    m_farewell_keys[sid] = key;
}

bool connection::begin_reauth()
{
    const uint64_t sid = m_setup_session;
    if (!sid)
        return false;
    // One begun before and not finished: begun again over its sign-in.
    if (m_reauth_saved.contains(sid))
    {
        m_sessions.erase(sid);
        return true;
    }
    const auto it = m_sessions.find(sid);
    if (it == m_sessions.end() || !it->second.valid || it->second.guest || it->second.binding)
        return false;
    m_reauth_saved.emplace(sid, std::move(it->second));
    m_sessions.erase(it);
    return true;
}

void connection::end_session(uint64_t sid)
{
    const holding_after hold(*this);
    m_reauth_saved.erase(sid);
    end_waiting(hold, [sid](const waiting& p) { return p.notify && p.req.session_id == sid; }, status::notify_cleanup);
    end_waiting(hold, [sid](const waiting& p) { return p.req.session_id == sid; }, status::user_session_deleted);
    const uint64_t now = m_now() / 10000 - 11644473600000ull;
    for (auto it = m_opens.begin(); it != m_opens.end();)
    {
        if (it->second.session != sid)
        {
            ++it;
            continue;
        }
        park_or_let_go(it->second, now);
        unindex_lease(it->second);
        it = m_opens.erase(it);
    }
    if (const auto s = m_sessions.find(sid); s != m_sessions.end())
    {
        if (s->second.valid)
            m_store.signed_out(s->second.who);
        // What its client sends it after is USER_SESSION_DELETED, signed with its key: a client of a signed session
        // takes nothing else (smbtorture smb2.session.reconnect1/2, reauth6).
        if (s->second.valid && !s->second.guest)
            farewell(sid, s->second.keys.signing);
        m_sessions.erase(s);
    }
    if (m_cfg.sessions)
        if (const auto b = m_cfg.sessions->by_id.find(sid); b != m_cfg.sessions->by_id.end() && b->second == this)
            m_cfg.sessions->by_id.erase(b);
}

void connection::closing()
{
    // Nothing more is answered on a connection that is gone.
    m_pending.clear();
    const uint64_t now = m_now() / 10000 - 11644473600000ull;
    for (auto& [vid, o] : m_opens)
        park_or_let_go(o, now);
    m_opens.clear();
    m_lease_opens.clear();
    m_sessions.clear();
}

// ─── Dispatch ───────────────────────────────────────────────────────────────

connection::holding_after::~holding_after()
{
    if (!*alive)
        return;
    if (c.m_dispatching > 1)
    {
        --c.m_dispatching;
        return;
    }
    // What it ended goes on now, each in turn and still held, so what one of them ends in its turn joins the line.
    for (size_t i = 0; i < c.m_after_due.size(); ++i)
    {
        const std::function<void()> f = std::move(c.m_after_due[i]);
        f();
        if (!*alive)
            return;
    }
    c.m_after_due.clear();
    --c.m_dispatching;
}

void connection::dispatch(const std::shared_ptr<work>& w, const header& h, std::string_view msg, reply r)
{
    const holding_after hold(*this);
    dispatch_one(w, h, msg, std::move(r));
}

void connection::dispatch_one(const std::shared_ptr<work>& w, const header& h, std::string_view msg, reply r)
{
    const auto c = static_cast<cmd>(h.command);
    // What one session sealed speaks for that session alone, or its keys would vouch for another's unsigned requests.
    // A session that is not there at all is said to be gone, as Windows answers it (MS-SMB2 3.3.5.2.9; smbtorture
    // smb2.compound.invalid2): no other session's work is done either way.
    if (w->sealed && h.session_id != w->sealed_session)
    {
        r(m_sessions.count(h.session_id) ? status::access_denied : status::user_session_deleted, {});
        return;
    }
    if (c == cmd::negotiate)
    {
        do_negotiate(msg, std::move(r));
        return;
    }
    if (!m_negotiated)
    {
        r(status::invalid_parameter, {});
        return;
    }
    if (c == cmd::session_setup)
    {
        do_session_setup(w, h, msg, std::move(r));
        return;
    }
    if (c == cmd::echo)
    {
        r(status::success, build_empty());
        return;
    }
    const auto s = m_sessions.find(h.session_id);
    if (s == m_sessions.end() || !s->second.valid)
    {
        // A session another connection holds, named here signed with its key (a channel whose binding failed):
        // said with that key, as smbd finds the session wherever it is (smbtorture smb2.session.bind_invalid_auth).
        if (s == m_sessions.end() && h.session_id && signed_by_holder(h.session_id, msg))
            w->elsewhere = h.session_id;
        r(status::user_session_deleted, {});
        return;
    }
    session& se = s->second;
    // A session that signs takes nothing unsigned, and one that seals nothing unsealed.
    if (se.encrypt && !w->sealed)
    {
        r(status::access_denied, {});
        return;
    }
    // A channel speaks for the session it was bound to, signed with its own key (MS-SMB2 3.3.5.2.4).
    if (w->channel)
        if (const auto ch = m_channels.find(w->channel); ch == m_channels.end() || ch->second.session != h.session_id)
        {
            r(status::user_session_deleted, {});
            return;
        }
    const std::string& key = signing_key(w->channel, h.session_id);
    // Checked off the loop with the key the session still has, or here.
    const bool checked = w->at < w->sig.size() && w->sig[w->at] >= 0 && w->sig_key[w->at] == key;
    if (!w->sealed && !se.guest &&
        !(checked ? w->sig[w->at] == 1 : signature_holds(m_dialect, m_signing, key, msg)))
    {
        r(status::access_denied, {});
        return;
    }
    // A CANCEL is judged by the signature first, so no one on the path ends a signed session's waits (audit R12-H9).
    if (c == cmd::cancel)
    {
        // The request it names by its async id, or by its message id while it had none (MS-SMB2 3.3.5.16).
        if (h.flags & flag_async)
        {
            if (const auto it = m_pending.find(h.async_id);
                it != m_pending.end() && it->second.req.session_id == h.session_id)
                complete(h.async_id, status::cancelled, {});
        }
        else
        {
            const holding_after hold(*this);
            end_waiting(hold, [&h](const waiting& p)
            {
                return p.req.message_id == h.message_id && p.req.session_id == h.session_id;
            }, status::cancelled);
        }
        r(status::success, {});
        return;
    }
    // What may wait is bounded, since each interim answer grants credits again (share_P76 9.3): on each channel, as
    // Windows and Samba count asynchronous credits per connection.
    if ((c == cmd::create || c == cmd::lock || c == cmd::change_notify) && pending_on(w->channel) >= max_pending)
    {
        r(status::insufficient_resources, {});
        return;
    }
    if (c == cmd::logoff)
    {
        const uint64_t sid = se.id;
        const holding_after hold(*this);
        end_waiting(hold, [sid](const waiting& p) { return p.notify && p.req.session_id == sid; }, status::notify_cleanup);
        end_waiting(hold, [sid](const waiting& p) { return p.req.session_id == sid; }, status::range_not_locked);
        // A durable open waits for its client's reconnect from another session, as at a connection's end
        // (smbtorture smb2.durable-open.reopen4).
        const uint64_t now = m_now() / 10000 - 11644473600000ull;
        std::erase_if(m_opens, [this, sid, now](auto& p)
        {
            if (p.second.session != sid)
                return false;
            park_or_let_go(p.second, now);
            unindex_lease(p.second);
            return true;
        });
        // The answer is signed with the session's key, so the session goes once it is made; the rest of its compound
        // runs inside r() and may have taken the session away already (a second LOGOFF), so it is looked up again.
        r(status::success, build_empty());
        if (const auto gone = m_sessions.find(sid); gone != m_sessions.end())
        {
            if (gone->second.valid)
                m_store.signed_out(gone->second.who);
            if (gone->second.valid && !gone->second.guest)
                farewell(sid, gone->second.keys.signing);
            m_sessions.erase(gone);
        }
        return;
    }
    if (c == cmd::tree_connect)
    {
        do_tree_connect(w, se.id, msg, std::move(r));
        return;
    }
    // An acknowledgment names its lease by key or its oplock by file id, whatever tree its header carries.
    if (c == cmd::oplock_break)
    {
        do_break_ack(w, se.id, h.tree_id, msg, std::move(r));
        return;
    }
    const auto t = se.trees.find(h.tree_id);
    if (t == se.trees.end())
    {
        r(status::network_name_deleted, {});
        return;
    }
    if (c == cmd::tree_disconnect)
    {
        const uint64_t sid = se.id;
        const uint32_t tid = h.tree_id;
        // What waits on the tree ends here; the rest of a compound behind it runs once this command is over, never
        // inside it, where a related TREE_DISCONNECT or LOGOFF took `t` and `se` away (audit full-1 H1).
        const holding_after hold(*this);
        end_waiting(hold, [sid, tid](const waiting& p)
                    {
                        return p.notify && p.req.session_id == sid && p.req.tree_id == tid;
                    }, status::notify_cleanup);
        end_waiting(hold, [sid, tid](const waiting& p) { return p.req.session_id == sid && p.req.tree_id == tid; },
                    status::range_not_locked);
        std::erase_if(m_opens, [this, sid, tid, &se](auto& p)
        {
            if (p.second.session != sid || p.second.tree != tid)
                return false;
            let_go(p.second);
            unindex_lease(p.second);
            --se.opens;
            return true;
        });
        se.trees.erase(t);
        r(status::success, build_empty());
        return;
    }
    if (c == cmd::create)
    {
        do_create(w, h, se.id, h.tree_id, msg, std::move(r));
        return;
    }
    if (c == cmd::ioctl)
    {
        ioctl_req q;
        if (!parse_ioctl(msg, q))
        {
            r(status::invalid_parameter, {});
            return;
        }
        open* io = q.id == file_id{~uint64_t{0}, ~uint64_t{0}} && !(h.flags & flag_related)
                       ? nullptr : find_open(w, q.id, se.id, h.tree_id);
        if (io && !channel_sequence_holds(*io, h))
        {
            r(status::file_not_available, {});
            return;
        }
        do_ioctl(io, msg, std::move(r));
        return;
    }
    // Every other command names an open file by its id, at the same place behind the StructureSize.
    file_id id;
    const size_t at = c == cmd::read || c == cmd::write ? 16 : c == cmd::query_info ? 24 : c == cmd::set_info ? 16 : 8;
    if (msg.size() < header_size + at + 16)
    {
        r(status::invalid_parameter, {});
        return;
    }
    std::memcpy(&id.persistent, msg.data() + header_size + at, 8);
    std::memcpy(&id.volatile_id, msg.data() + header_size + at + 8, 8);
    open* o = find_open(w, id, se.id, h.tree_id);
    if (!o)
    {
        r(status::file_closed, {});
        return;
    }
    w->last_id = o->id;
    const uint64_t vid = o->id.volatile_id;
    // A change sent again on another channel after a newer one is refused, so it cannot undo what came since.
    if ((c == cmd::write || c == cmd::set_info) && !channel_sequence_holds(*o, h))
    {
        r(status::file_not_available, {});
        return;
    }
    switch (c)
    {
        case cmd::close:           do_close(vid, msg, std::move(r)); return;
        case cmd::read:            do_read(w, h, vid, msg, std::move(r)); return;
        case cmd::change_notify:   do_change_notify(w, h, vid, msg, std::move(r)); return;
        case cmd::write:           do_write(w, vid, msg, std::move(r)); return;
        case cmd::flush:           do_flush(vid, std::move(r)); return;
        case cmd::query_directory: do_query_directory(vid, msg, std::move(r)); return;
        case cmd::query_info:      do_query_info(vid, msg, std::move(r)); return;
        case cmd::set_info:        do_set_info(w, h, vid, msg, std::move(r)); return;
        case cmd::lock:            do_lock(w, h, vid, msg, std::move(r)); return;
        default:                   r(status::not_supported, {}); return;
    }
}

// ─── NEGOTIATE and SESSION_SETUP ────────────────────────────────────────────

void connection::do_smb1_negotiate(bool any, reply r)
{
    negotiate_resp a;
    a.dialect       = any ? dialect_wildcard : dialect_202;
    a.server_guid   = m_cfg.guid;
    a.security_mode = security_signing_enabled | security_signing_required;
    a.capabilities  = cap_large_mtu;
    a.system_time   = m_now();
    a.security_blob = offered_mechs();
    header h;
    h.command = static_cast<uint16_t>(cmd::negotiate);
    h.flags   = flag_response;
    h.credits = grant(0, 1);
    std::string msg;
    write_header(msg, h);
    msg += build_negotiate(a);
    if (!any)
    {
        m_dialect    = dialect_202;
        m_negotiated = true;
    }
    r(status::success, std::move(msg));
}

void connection::do_negotiate(std::string_view msg, reply r)
{
    negotiate_req q;
    if (m_negotiated || !parse_negotiate(msg, q))
    {
        r(status::invalid_parameter, {});
        return;
    }
    const uint16_t d = choose_dialect(q);
    if (!d)
    {
        r(status::not_supported, {});
        return;
    }
    m_dialect       = d;
    m_offer         = q;
    m_negotiated    = true;
    m_security_mode = security_signing_enabled | security_signing_required;
    negotiate_resp a;
    a.dialect       = d;
    a.security_mode = m_security_mode;
    a.server_guid   = m_cfg.guid;
    a.capabilities  = cap_large_mtu | (d >= dialect_210 ? cap_leasing : 0) |
                      (d >= dialect_300 ? cap_directory_leasing | cap_persistent_handles : 0) |
                      (m_cfg.dfs_targets.empty() ? 0 : cap_dfs) |
                      (d >= dialect_300 && m_cfg.sessions ? cap_multi_channel : 0);
    a.system_time   = m_now();
    a.security_blob = offered_mechs();
    if (d >= dialect_300 && m_cfg.encrypt && (d == dialect_311 || (q.capabilities & cap_encryption)))
        a.capabilities |= d == dialect_311 ? 0 : cap_encryption;
    if (d == dialect_311)
    {
        m_cipher  = m_cfg.encrypt ? choose_cipher(q) : 0;
        m_signing = choose_signing(q);
        a.cipher  = m_cipher;
        a.signing = m_signing;
        a.has_signing = !q.signing.empty();
        a.salt    = random_bytes(32);
        m_preauth = preauth_next(preauth_start(), msg);
        if (!q.compression.empty())
        {
            // Every algorithm of [MS-XCA] is opened; Pattern_V1 only stands in a chain.
            const bool chained = q.compression_flags & compression_chained;
            for (const uint16_t c : q.compression)
                if (((c >= 1 && c <= 3) || (c == 4 && chained)) &&
                    std::find(m_compression.begin(), m_compression.end(), c) == m_compression.end())
                    m_compression.push_back(c);
            m_compression_chained = chained && !m_compression.empty();
            m_compress_send = choose_compression(m_compression, m_compression_chained, m_wan);
            a.compression = m_compression.empty() ? std::vector<uint16_t>{0} : m_compression;
            a.compression_flags = m_compression_chained ? compression_chained : 0;
        }
    }
    else if (d >= dialect_300)
        m_cipher = (q.capabilities & cap_encryption) && m_cfg.encrypt ? cipher_aes128_ccm : 0;
    m_posix = d == dialect_311 && q.posix;
    a.posix = m_posix;
    m_capabilities = a.capabilities;
    r(status::success, build_negotiate(a));
}

void connection::do_session_setup(const std::shared_ptr<work>& w, const header& h, std::string_view msg, reply r)
{
    session_setup_req q;
    m_setup_previous = 0;
    if (!parse_session_setup(msg, q))
    {
        r(status::invalid_parameter, {});
        return;
    }
    // The session a reconnect names, for the one this sign-in makes (it is ended once that one is signed in).
    m_setup_previous = (q.flags & setup_binding) ? 0 : q.previous_session;
    m_setup_session = (q.flags & setup_binding) ? 0 : h.session_id;
    m_bind_next = 0;
    // Binding (multichannel, MS-SMB2 3.3.5.5.2): a session of another connection on this shard, on SMB 3, joined by
    // this connection once it signs in again; the request signed with the session's key.
    if ((q.flags & setup_binding) && !m_sessions.contains(h.session_id))
    {
        connection* primary = holder_of(h.session_id);
        if (!primary || primary == this)
        {
            // A session another shard gave (a connection of another ClientGuid is handed elsewhere at NEGOTIATE)
            // cannot be joined from here: not accepted, rather than deleted, which would have the client begin a new
            // one (as Samba answers a session of another node).
            r(shard_of_session(h.session_id) != m_cfg.shard ? status::request_not_accepted
                                                            : status::user_session_deleted, {});
            return;
        }
        // Signed with the session's key and algorithm, or it is not the session's and nothing is said with that key
        // (as smbd checks it first): ACCESS_DENIED, unsigned.
        if (!signed_by_holder(h.session_id, msg))
        {
            r(status::access_denied, {});
            return;
        }
        // Answered signed with the session's key from here, as the client checks it, also when it is refused
        // (MS-SMB2 3.3.4.1.1: no channel yet, Session.SigningKey).
        w->elsewhere = h.session_id;
        // The signing algorithms meet as Windows and Samba have them meet: one of them AES-GMAC, and the other not,
        // is out of sequence when the session's is GMAC and not supported when this connection's is; HMAC-SHA256 and
        // AES-CMAC join each other.
        const auto algorithm = [](uint16_t dialect, uint16_t signing)
        {
            return dialect < dialect_300 ? sign_hmac_sha256 : dialect == dialect_311 ? signing : sign_aes_cmac;
        };
        const uint16_t theirs = algorithm(primary->m_dialect, primary->m_signing), ours = algorithm(m_dialect, m_signing);
        if (theirs != ours && (theirs == sign_aes_gmac || ours == sign_aes_gmac))
        {
            r(theirs == sign_aes_gmac ? status::request_out_of_sequence : status::not_supported, {});
            return;
        }
        if (m_dialect < dialect_300 || !(m_capabilities & cap_multi_channel))
        {
            r(status::request_not_accepted, {});
            return;
        }
        // The same dialect and cipher as the session's connection; of the same client or another (a ClientGuid is no
        // proof of anything, the key is).
        if (primary->m_dialect != m_dialect || primary->m_cipher != m_cipher)
        {
            r(status::invalid_parameter, {});
            return;
        }
        m_bind_next = h.session_id;
    }
    else if (q.flags & setup_binding)
    {
        // A binding's later leg: the session it began here, which carries the flag already.
        const auto it = m_sessions.find(h.session_id);
        if (it == m_sessions.end() || !it->second.binding)
        {
            r(status::request_not_accepted, {});
            return;
        }
    }
    else if (h.session_id && !m_sessions.contains(h.session_id) && !m_reauth_saved.contains(h.session_id))
    {
        // A sign-in again (no binding) of a session this connection does not have: none (MS-SMB2 3.3.5.5), not a
        // new one under another id; of another connection's, said with its key when the request is signed with it
        // (smbtorture smb2.session.bind_negative_*).
        if (signed_by_holder(h.session_id, msg))
            w->elsewhere = h.session_id;
        r(status::user_session_deleted, {});
        return;
    }
    // A re-authentication's leg is checked as any request of its session (MS-SMB2 3.3.5.2.4, as smbd does), with the
    // key of the channel it came by: one unsigned, or signed with another key, is not the session's -- ACCESS_DENIED,
    // the session left as it was (smbtorture smb2.session.bind_negative_smb3signCtoH*: a sign-in on a bound channel
    // signed with the session's key; before, any leg naming a session began its re-authentication, and one that then
    // failed ended it).
    if (!(q.flags & setup_binding) && h.session_id && !w->sealed)
    {
        std::string_view key;
        if (const auto it = m_sessions.find(h.session_id); it != m_sessions.end() && it->second.valid && !it->second.guest)
            key = signing_key(w->channel, h.session_id);
        else if (const auto rs = m_reauth_saved.find(h.session_id); rs != m_reauth_saved.end())
        {
            const auto ch = w->channel ? m_channels.find(w->channel) : m_channels.end();
            key = ch != m_channels.end() && ch->second.session == h.session_id ? std::string_view(ch->second.signing)
                                                                               : std::string_view(rs->second.keys.signing);
        }
        if (!key.empty() && (!(h.flags & flag_signed) || !signature_holds(m_dialect, m_signing, key, msg)))
        {
            r(status::access_denied, {});
            return;
        }
    }
    spnego::client_token tok;
    std::string ntlm_msg;
    bool wrapped = true;
    if (std::string_view(q.blob).starts_with(std::string_view("NTLMSSP\0", 8)))
    {
        wrapped = false;
        ntlm_msg.assign(q.blob);
    }
    else if (spnego::parse_client(q.blob, tok))
        ntlm_msg = tok.mech_token;
    else
    {
        r(status::logon_failure, {});
        return;
    }
    const auto wrap = [wrapped](spnego::neg_state st, std::string_view mech, std::string_view token,
                                std::string_view mic = {})
    {
        return wrapped ? spnego::server_resp(st, mech, token, mic) : std::string(token);
    };
    // IAKerb: the client's first choice, or a session a former IAKerb message began.
    {
        const auto ik = m_sessions.find(h.session_id);
        const bool first = wrapped && tok.init && !tok.mechs.empty() && tok.mechs.front() == "1.3.6.1.5.2.5" &&
                           m_store.kerberos_ready();
        const bool next = wrapped && !tok.init && ik != m_sessions.end() && !ik->second.valid && ik->second.iakerb;
        if (first || next)
        {
            iakerb_step(w, h, msg, std::move(tok.mech_token), first, std::move(r));
            return;
        }
    }
    // Kerberos: an init whose token is an AP-REQ of one of the Kerberos mechanisms (the client's first choice).
    if (wrapped && tok.init && !tok.mechs.empty() &&
        (tok.mechs.front() == spnego::oid_krb5 || tok.mechs.front() == spnego::oid_ms_krb5) &&
        !tok.mech_token.empty() && static_cast<uint8_t>(tok.mech_token[0]) == 0x60 && m_store.kerberos_ready())
    {
        kerberos_setup(w, h, msg, std::move(tok.mech_token), tok.mechs.front(), std::move(r));
        return;
    }
    uint32_t flags = 0;
    if (ntlm::parse_negotiate(ntlm_msg, flags))
    {
        // What is kept of it is bounded: a NEGOTIATE and a mechanism list are a few dozen bytes from any client.
        if (ntlm_msg.size() > max_signin_bytes || tok.mech_types.size() > max_signin_bytes)
        {
            r(status::logon_failure, {});
            return;
        }
        // A few sign-ins may be under way on one connection; one more ends the oldest.
        // The oldest by when it was begun: an id's middle is random, so the smallest is any of them.
        size_t begun = 0;
        uint64_t oldest = 0, first = 0;
        for (const auto& [id, se] : m_sessions)
            if (!se.valid)
            {
                ++begun;
                if (!oldest || se.begun < first)
                {
                    oldest = id;
                    first = se.begun;
                }
            }
        if (m_sessions.size() - begun >= max_sessions)
        {
            r(status::insufficient_resources, {});
            return;
        }
        if (begun >= max_signing_in)
            m_sessions.erase(oldest);
        // A new session, which the CHALLENGE answers.
        session s;
        s.began_ms = m_now() / 10000;
        s.begun = ++m_signins_begun;
        // The shard on top, random bits below it (no session of another connection is guessed), a count at the bottom
        // so two of this connection's never meet.
        {
            const std::string rnd = random_bytes(8);
            uint64_t v = 0;
            for (const char ch : rnd)
                v = v << 8 | static_cast<uint8_t>(ch);
            s.id = static_cast<uint64_t>(m_cfg.shard) << 56 | (v & 0x00FFFFFFFFFF0000ull) | (m_next_session++ & 0xFFFF);
            if (s.id == ~uint64_t{0} || s.id == 0)
                s.id = static_cast<uint64_t>(m_cfg.shard) << 56 | 1;
        }
        // A binding signs in again under the session it joins.
        if (m_bind_next)
        {
            s.id = std::exchange(m_bind_next, 0);
            s.binding = true;
        }
        s.preauth = m_preauth;
        if (m_dialect == dialect_311)
            s.preauth = preauth_next(s.preauth, msg);
        s.server_challenge = random_bytes(8);
        s.ntlm_negotiate = ntlm_msg;
        s.mech_types = tok.mech_types;
        s.mic_due = wrapped && !tok.mechs.empty() && tok.mechs.front() != spnego::oid_ntlmssp;
        ntlm::target t{m_cfg.netbios_domain, m_cfg.netbios_name, m_cfg.dns_name, m_cfg.dns_name};
        s.ntlm_challenge = ntlm::make_challenge(flags, s.server_challenge, t, m_now());
        if (!s.binding && begin_reauth())
            s.id = m_setup_session;
        s.who.address  = m_peer;
        s.who.protocol = "smb";
        s.previous = s.binding ? 0 : m_setup_previous;
        const uint64_t sid = s.id;
        const std::string challenge = s.ntlm_challenge;
        m_sessions.emplace(sid, std::move(s));
        w->made_session = sid;
        r(status::more_processing_required,
          build_session_setup(0, wrap(spnego::neg_state::accept_incomplete, spnego::oid_ntlmssp, challenge)));
        return;
    }
    const auto it = m_sessions.find(h.session_id);
    ntlm::authenticate a;
    if (it == m_sessions.end() || it->second.valid || !ntlm::parse_authenticate(ntlm_msg, a))
    {
        if (it != m_sessions.end() && !it->second.valid)
            m_sessions.erase(it);
        r(status::logon_failure, {});
        return;
    }
    session& s = it->second;
    if (m_dialect == dialect_311)
        s.preauth = preauth_next(s.preauth, msg);
    const uint64_t sid = s.id;
    if (a.anonymous())
    {
        s.guest = true;
        // mesh_login = on: a guest from a mesh address with a user is that user's session, with --anonymous or not.
        fs::who from = s.who;
        from.address = m_peer;
        const bool mesh = m_store.mesh_login_of(from, s.mesh_user, s.mesh_account);
        signed_in(sid, m_cfg.guests || mesh, {}, a.flags, !tok.mic.empty(), wrapped, std::move(r));
        return;
    }
    // The address's failures on every shard are counted before the password is checked (audit R12-H5).
    s.who.user = a.user;
    auto alive = m_alive;
    m_store.may_sign_in(s.who, [this, alive, sid, a, tok, wrapped, ntlm_msg, r = std::move(r)](int64_t barred) mutable
    {
        if (!*alive)
            return;
        const auto it = m_sessions.find(sid);
        if (it == m_sessions.end() || it->second.valid)
        {
            r(status::logon_failure, {});
            return;
        }
        session& s = it->second;
        if (barred != 0)
        {
            m_sessions.erase(it);
            r(barred > 0 ? status::account_locked_out : status::insufficient_resources, {});
            return;
        }
        // By the NT hash the backing keeps, or the backing asks where it is kept (an idp's drive passwords).
        m_store.check_ntlm(s.who, a, s.server_challenge,
            [this, alive, sid, a, tok, wrapped, ntlm_msg, r = std::move(r)](fs::ntlm_check c) mutable
        {
            if (!*alive)
                return;
            const auto it = m_sessions.find(sid);
            if (it == m_sessions.end() || it->second.valid)
            {
                r(status::logon_failure, {});
                return;
            }
            session& s = it->second;
            bool ok = c.ok && ntlm::mic_holds(a, c.key, s.ntlm_negotiate, s.ntlm_challenge, ntlm_msg);
            // A client's mechListMIC holds over the mechanisms it offered, or someone between took one away.
            if (ok && wrapped && !tok.mic.empty())
                ok = crypto::secure_equal(tok.mic, ntlm::sign(c.key, a.flags, false, 0, s.mech_types));
            if (ok && !c.account.empty())
            {
                // The account's username is who the session is, and its device's sid what a revocation ends.
                s.who.user      = c.username;
                s.who.account   = c.account;
                s.who.sid       = c.sid;
                s.who.issued_ms = c.issued_ms;
            }
            m_store.signed_in(s.who, ok);
            signed_in(sid, ok, std::move(c.key), a.flags, !tok.mic.empty(), wrapped, std::move(r));
        });
    });
}

std::string connection::offered_mechs()
{
    if (m_store.kerberos_ready())
        return spnego::server_init({spnego::oid_ms_krb5, spnego::oid_krb5, "1.3.6.1.5.2.5", spnego::oid_ntlmssp});
    return spnego::server_init({spnego::oid_ntlmssp});
}

uint64_t connection::kerberos_session(const std::shared_ptr<work>& w, std::string_view msg)
{
    size_t signing_in = 0;
    uint64_t oldest = 0, first = 0;
    for (const auto& [id, se] : m_sessions)
        if (!se.valid)
        {
            ++signing_in;
            if (!oldest || se.begun < first)
            {
                oldest = id;
                first = se.begun;
            }
        }
    if (m_sessions.size() - signing_in >= max_sessions)
        return 0;
    if (signing_in >= max_signing_in)
        m_sessions.erase(oldest);
    session s;
    s.began_ms = m_now() / 10000;
    s.begun = ++m_signins_begun;
    {
        const std::string rnd = random_bytes(8);
        uint64_t v = 0;
        for (const char ch : rnd)
            v = v << 8 | static_cast<uint8_t>(ch);
        s.id = static_cast<uint64_t>(m_cfg.shard) << 56 | (v & 0x00FFFFFFFFFF0000ull) | (m_next_session++ & 0xFFFF);
        if (s.id == ~uint64_t{0} || s.id == 0)
            s.id = static_cast<uint64_t>(m_cfg.shard) << 56 | 1;
    }
    if (m_bind_next)
    {
        s.id = std::exchange(m_bind_next, 0);
        s.binding = true;
    }
    s.preauth = m_preauth;
    if (m_dialect == dialect_311)
        s.preauth = preauth_next(s.preauth, msg);
    if (!s.binding && begin_reauth())
        s.id = m_setup_session;
    s.who.address  = m_peer;
    s.who.protocol = "smb";
    s.kerberos = true;
    s.previous = s.binding ? 0 : m_setup_previous;
    const uint64_t sid = s.id;
    m_sessions.emplace(sid, std::move(s));
    w->made_session = sid;
    return sid;
}

bool durable_table::save(std::string& why)
{
    if (!persistent_dirty || path.empty())
        return true;
    std::string text;
    for (const auto& [id, line] : persistent)
        text += line;
    // The page cache is enough: what it is for is a worker started again on the same machine.
    if (!socketley::replace_file(path, text, socketley::durability::none, &why))
        return false;
    persistent_dirty = false;
    return true;
}

void connection::restore_persistent(const server_config& cfg, fs::backing& store, uint64_t now_ms)
{
    if (!cfg.durable || cfg.durable->path.empty())
        return;
    std::string text;
    if (!socketley::read_file(cfg.durable->path, text, {.missing_ok = true, .max_bytes = 16u << 20}) || text.empty())
        return;
    auto table = cfg.durable;
    table->persistent_dirty = true;
    std::weak_ptr<durable_table> weak = table;
    for (size_t at = 0; at < text.size();)
    {
        const size_t nl = std::min(text.find('\n', at), text.size());
        const std::string_view line = std::string_view(text).substr(at, nl - at);
        at = nl + 1;
        open_record rec;
        if (!parse_persistent_line(line, rec))
            continue;
        fs::who who;
        who.user = rec.user;
        who.protocol = "smb";
        const std::vector<fs::share> shares = store.shares(who);
        const auto sh = std::find_if(shares.begin(), shares.end(), [&rec](const fs::share& x) { return x.name == rec.share; });
        // One whose client was to be back before now is gone (left out of the file written next); one whose client
        // held it when the last worker ended waits its timeout from now.
        if (rec.deadline_ms && rec.deadline_ms <= now_ms)
            continue;
        if (sh == shares.end() || !sh->persistent || table->parked.size() >= durable_table::max_parked)
            continue;
        if (!rec.deadline_ms)
            rec.deadline_ms = now_ms + rec.durable_ms;
        // Kept in the file while it waits, and opened again as it was: its share modes, its lease.
        table->persistent[rec.id] = persistent_line(rec);
        const fs::share share = *sh;
        fs::open_ask ask;
        ask.uses = fs::uses_of_access(rec.access, rec.writable);
        ask.shares = rec.share_access & fs::use_all;
        ask.not_stat = (rec.access & ~stat_access) != 0;
        ask.not_stat_oplock = (rec.access & ~stat_access_oplock) != 0;
        ask.may_wait = false;
        if (rec.leased || rec.oplock)
        {
            ask.lease.key = rec.fs_lease_key;
            ask.lease.want = rec.cached;
            ask.lease.level_only = rec.oplock;
        }
        fs::backing* sp = &store;
        const auto forget = [weak, id = rec.id]()
        {
            if (auto t = weak.lock(); t && t->persistent.erase(id))
                t->persistent_dirty = true;
        };
        store.stat(who, share, rec.key, [sp, weak, who, share, ask, rec, now_ms, forget](fs::node n)
        {
            if (n.err != fs::fs_err::ok)
            {
                forget();
                return;
            }
            sp->open(who, share, rec.key, ask, [sp, weak, who, share, rec, n, now_ms, forget](
                                                   fs::fs_err e, std::shared_ptr<fs::handle> h, fs::open_got got)
            {
                auto t = weak.lock();
                if (!t || e != fs::fs_err::ok || !h)
                {
                    if (h)
                        h->closing([](bool, bool) {});
                    forget();
                    return;
                }
                auto o = std::make_shared<open>();
                o->id = {rec.id, 0};
                o->key = rec.key;
                o->writable = rec.writable;
                o->access = rec.access;
                o->n = n;
                o->handle = std::move(h);
                o->leased = rec.leased;
                o->oplock = rec.oplock;
                std::memcpy(o->lease.key.data(), rec.lease_key.data(), rec.lease_key.size());
                o->lease.v2 = rec.lease_v2;
                o->lease_v2 = rec.lease_v2;
                o->cached = got.lease_state;
                o->durable = true;
                o->durable_ms = rec.durable_ms;
                o->create_guid = rec.create_guid;
                o->client_guid = rec.client_guid;
                o->persistent = true;
                o->share_access = rec.share_access;
                o->fs_lease_key = rec.fs_lease_key;
                o->persist_user = rec.user;
                o->persist_share = rec.share;
                // Its locks taken again before any other client can reach the file through this worker; where they
                // cannot be, it holds none.
                o->held = rec.locks;
                if (!rec.locks.empty())
                    o->handle->lock(rec.locks, false, [o](fs::fs_err le)
                    {
                        if (le != fs::fs_err::ok)
                            o->held.clear();
                    });
                durable_table::entry pe;
                pe.user = rec.user;
                pe.create_guid = rec.create_guid;
                pe.expires_ms = rec.deadline_ms;
                pe.open = o;
                pe.release = [sp, o, share, who, forget]()
                {
                    forget();
                    release(*sp, *o, share, who);
                };
                sink_parked(o, t);
                t->parked[rec.id] = std::move(pe);
            });
        });
    }
}

bool connection::create_replay(const std::shared_ptr<work>& w, const header& h, uint64_t sid, const create_req& q,
                               reply& r)
{
    if (!(h.flags & flag_replay) || m_dialect < dialect_300)
        return false;
    std::string guid;
    for (const create_context& c : q.contexts)
        if (c.name == "DH2Q" && c.data.size() >= 32)
            guid.assign(c.data.substr(16, 16));
    if (guid.empty())
        return false;
    for (const auto& [vid, o] : m_opens)
    {
        if (!o.durable || o.create_guid != guid || o.session != sid)
            continue;
        // The answer the first CREATE had: the open, its lease or oplock, its durable handle.
        create_resp a;
        a.action = action_opened;
        a.basics = basics_of(o.n);
        a.id = o.id;
        if (o.leased)
        {
            a.oplock = oplock_lease;
            lease_ctx l = o.lease;
            l.state = o.cached;
            a.contexts.emplace_back("RqLs", build_lease_ctx(l));
        }
        else if (o.oplock)
            a.oplock = oplock_of_cached(o.cached);
        std::string dh;
        put32(dh, o.durable_ms);
        put32(dh, o.persistent ? 2 : 0);
        a.contexts.emplace_back("DH2Q", dh);
        w->last_id = o.id;
        r(status::success, build_create(a));
        return true;
    }
    return false;
}

bool connection::durable_reconnect(const std::shared_ptr<work>& w, uint64_t sid, uint32_t tid, const create_req& q,
                                   reply& r)
{
    // DHnC: the file id (16 bytes); DH2C: the file id, the CreateGuid and flags (36).
    uint64_t persistent = 0;
    std::string guid;
    bool asked = false, v2 = false;
    for (const create_context& c : q.contexts)
        if (c.name == "DH2C" && c.data.size() >= 36)
        {
            persistent = le64(c.data, 0);
            guid.assign(c.data.substr(16, 16));
            asked = v2 = true;
        }
        else if (c.name == "DHnC" && c.data.size() >= 16)
        {
            persistent = le64(c.data, 0);
            asked = true;
        }
    if (!asked)
        return false;
    // A reconnect of either version beside a durable request, or beside the other version's, is no request
    // (MS-SMB2 3.3.5.9.7 and 3.3.5.9.12; smbtorture smb2.durable-v2-open.create-blob).
    const auto has = [&q](std::string_view n)
    {
        return std::any_of(q.contexts.begin(), q.contexts.end(), [n](const create_context& c) { return c.name == n; });
    };
    if (v2 ? has("DHnQ") || has("DHnC") || has("DH2Q") : has("DH2Q") || has("DH2C"))
    {
        r(status::invalid_parameter, {});
        return true;
    }
    session& s = m_sessions.at(sid);
    const auto it = m_cfg.durable ? m_cfg.durable->parked.find(persistent) : decltype(m_cfg.durable->parked)::iterator{};
    // MS-SMB2 3.3.5.9.7/12: only the same user takes it back, and a v2 open only with its CreateGuid (a v1 open has
    // none: a v2 reconnect takes it with a CreateGuid of zeros alone).
    if (!m_cfg.durable || it == m_cfg.durable->parked.end() || it->second.user != s.who.user ||
        (v2 && guid != (it->second.create_guid.empty() ? std::string(16, '\0') : it->second.create_guid)))
    {
        r(status::object_name_not_found, {});
        return true;
    }
    auto parked = std::static_pointer_cast<open>(it->second.open);
    // A leased open is its client's: taken back by the same ClientGuid alone (MS-SMB2 3.3.5.9.7, smbtorture
    // smb2.durable-open.reopen1a-lease).
    // One a restart loaded from a line without its ClientGuid (an older build's) is taken by its lease and name alone.
    if (parked->leased && !parked->client_guid.empty() &&
        parked->client_guid != std::string(reinterpret_cast<const char*>(m_offer.client_guid.data()), 16))
    {
        r(status::object_name_not_found, {});
        return true;
    }
    // A leased one also by its lease and under its name: none, another key or another file is not found
    // (MS-SMB2 3.3.5.9.7; smbtorture smb2.durable-open.reopen2-lease).
    if (parked->leased)
    {
        bool same_lease = false;
        for (const create_context& c : q.contexts)
            if (lease_ctx l; c.name == "RqLs" && parse_lease_ctx(c.data, l))
                same_lease = l.key == parked->lease.key;
        std::string path, stream, key, a, b;
        const tree& t = s.trees.at(tid);
        const bool same_name = fs::windows_path(q.name, path, stream) == fs::fs_err::ok &&
                               fs::path_to_key(path, '/', t.share.prefix, false, key) == fs::fs_err::ok &&
                               stream == parked->stream &&
                               (key == parked->key || (!t.share.case_sensitive && unicode::fold(key, a) &&
                                                       unicode::fold(parked->key, b) && a == b));
        // Its lease under another name is a request that cannot be (INVALID_PARAMETER), unlike an oplock's.
        if (!same_lease || !same_name)
        {
            r(same_lease ? status::invalid_parameter : status::object_name_not_found, {});
            return true;
        }
    }
    m_cfg.durable->parked.erase(it);
    open o = std::move(*parked);
    if (o.persistent)
        set_deadline(*m_cfg.durable, o.id.persistent, 0);
    o.session = sid;
    o.tree = tid;
    o.id.volatile_id = m_next_open++;
    create_resp a;
    a.action = action_opened;
    // The file as the open has it, its uncommitted writes too (smbtorture smb2.durable-open.read-only).
    a.basics = entry_of(o).basics;
    a.id = o.id;
    if (o.leased)
    {
        a.oplock = oplock_lease;
        lease_ctx l = o.lease;
        l.state = o.cached;
        a.contexts.emplace_back("RqLs", build_lease_ctx(l));
    }
    else if (o.oplock)
        a.oplock = oplock_of_cached(o.cached);
    // No context answers the DHnC or DH2C itself (MS-SMB2 2.2.14.2 has none, 3.3.5.9.7 and 3.3.5.9.12 give the lease's
    // alone): an empty one is no structure a client can read, and smbprotocol fails the reconnect on it.
    route_breaks(o);
    w->last_id = o.id;
    keep_open(std::move(o));
    r(status::success, build_create(a));
    return true;
}

void connection::kerberos_setup(const std::shared_ptr<work>& w, const header& h, std::string_view msg,
                                std::string token, std::string mech, reply r)
{
    (void)h;
    const uint64_t sid = token.size() <= 64 * 1024 ? kerberos_session(w, msg) : 0;
    if (!sid)
    {
        r(status::insufficient_resources, {});
        return;
    }
    kerberos_finish(sid, std::move(token), std::move(mech), std::move(r));
}

void connection::kerberos_finish(uint64_t sid, std::string token, std::string mech, reply r)
{
    auto alive = m_alive;
    m_store.accept_kerberos(m_sessions.at(sid).who, std::move(token),
                            [this, alive, sid, mech = std::move(mech), r = std::move(r)](fs::kerberos_check c) mutable
    {
        if (!*alive)
            return;
        const auto it = m_sessions.find(sid);
        if (it == m_sessions.end() || it->second.valid)
        {
            r(status::logon_failure, {});
            return;
        }
        session& s = it->second;
        if (c.ok)
        {
            s.who.user      = c.username;
            s.who.account   = c.account;
            s.who.issued_ms = c.issued_ms;
            s.who.principal = c.principal;
            s.answer_token  = std::move(c.answer);
            s.answer_mech   = mech;
        }
        m_store.signed_in(s.who, c.ok);
        if (m_cfg.counters && c.ok)
            ++m_cfg.counters->logins_kerberos_ok;
        else if (m_cfg.counters)
            ++m_cfg.counters->logins_kerberos_fail;
        signed_in(sid, c.ok, std::move(c.key), 0, false, true, std::move(r));
    });
}

void connection::iakerb_step(const std::shared_ptr<work>& w, const header& h, std::string_view msg, std::string token,
                             bool first, reply r)
{
    static constexpr std::string_view iakerb_oid = "1.3.6.1.5.2.5";
    std::string mech;
    uint16_t tok_id = 0;
    std::string_view body;
    if (token.size() > 64 * 1024 || !krb5::gss_unframe(token, mech, tok_id, body) || mech != krb5::oid_iakerb())
    {
        if (!first)
            m_sessions.erase(h.session_id);
        r(status::logon_failure, {});
        return;
    }
    uint64_t sid = h.session_id;
    if (first)
    {
        sid = kerberos_session(w, msg);
        if (!sid)
        {
            r(status::insufficient_resources, {});
            return;
        }
        m_sessions.at(sid).iakerb = true;
    }
    else if (m_dialect == dialect_311)
        m_sessions.at(sid).preauth = preauth_next(m_sessions.at(sid).preauth, msg);
    // The AP-REQ: the sign-in ends as a Kerberos one does (the FINISHED checksum is not asked for).
    if (tok_id == krb5::tok_ap_req)
    {
        kerberos_finish(sid, std::move(token), std::string(iakerb_oid), std::move(r));
        return;
    }
    // IAKERB_PROXY (0x0501): the IAKERB-HEADER, then the KDC message, which goes to the KDC as it is.
    std::string_view rest = body, header_content;
    uint8_t tag = 0;
    const std::string_view before = rest;
    if (tok_id != 0x0501 || !der::take(rest, tag, header_content) || tag != der::sequence || rest.empty())
    {
        m_sessions.erase(sid);
        r(status::logon_failure, {});
        return;
    }
    const std::string hdr(before.substr(0, before.size() - rest.size()));
    auto alive = m_alive;
    m_store.kdc_proxy(m_sessions.at(sid).who, std::string(rest),
                      [this, alive, sid, hdr, first, r = std::move(r)](bool ok, std::string reply) mutable
    {
        if (!*alive)
            return;
        const auto it = m_sessions.find(sid);
        if (it == m_sessions.end() || it->second.valid || !ok)
        {
            if (it != m_sessions.end() && !it->second.valid)
                m_sessions.erase(it);
            r(status::logon_failure, {});
            return;
        }
        const std::string out = krb5::gss_frame(krb5::oid_iakerb(), 0x0501, hdr + reply);
        r(status::more_processing_required,
          build_session_setup(0, spnego::server_resp(spnego::neg_state::accept_incomplete,
                                                     first ? iakerb_oid : std::string_view{}, out)));
    });
}

void connection::signed_in(uint64_t sid, bool ok, std::string key, uint32_t ntlm_flags, bool client_mic, bool wrapped,
                           reply r)
{
    const auto it = m_sessions.find(sid);
    if (!ok || it == m_sessions.end())
    {
        if (m_cfg.counters && !(it != m_sessions.end() && it->second.kerberos))
            ++(it != m_sessions.end() && it->second.guest ? m_cfg.counters->logins_guest_fail
                                                          : m_cfg.counters->logins_ntlm_fail);
        if (it != m_sessions.end())
            m_sessions.erase(it);
        // A re-authentication that fails ends the session it was of (smbtorture smb2.session.reauth6); its answer is
        // signed with the session's key all the same.
        if (const auto saved = m_reauth_saved.find(sid); saved != m_reauth_saved.end())
        {
            farewell(sid, saved->second.keys.signing);
            m_sessions.emplace(sid, std::move(saved->second));
            m_reauth_saved.erase(saved);
            end_session(sid);
        }
        r(status::logon_failure, {});
        return;
    }
    // The script's on_session first, when it has one; the sign-in goes on once it allows it.
    if (!it->second.hooked && m_store.hooks_sessions())
    {
        it->second.hooked = true;
        fs::who who = it->second.who;
        who.guest = it->second.guest;
        auto alive = m_alive;
        m_store.admit_session(who, [this, alive, sid, key = std::move(key), ntlm_flags, client_mic, wrapped, r](
                                       bool allowed) mutable
        {
            if (!*alive)
                return;
            signed_in(sid, allowed, std::move(key), ntlm_flags, client_mic, wrapped, std::move(r));
        });
        return;
    }
    session& s = it->second;
    // A re-authentication: the same user has signed in again, so the session it was of comes back as it was -- its
    // keys, its sealing, its opens -- and the answer is signed with them; another user's ends it.
    if (const auto saved = m_reauth_saved.find(sid); saved != m_reauth_saved.end())
    {
        session old = std::move(saved->second);
        m_reauth_saved.erase(saved);
        const bool same = !s.guest && old.who.user == s.who.user && old.who.account == s.who.account;
        std::string mic;
        if (same && wrapped && !s.mech_types.empty() && (s.mic_due || client_mic))
            mic = ntlm::sign(key, ntlm_flags, true, 0, s.mech_types);
        const std::string token = !s.answer_token.empty()
                                      ? spnego::server_resp(spnego::neg_state::accept_completed, s.answer_mech,
                                                            s.answer_token)
                                  : wrapped ? spnego::server_resp(spnego::neg_state::accept_completed, {}, {}, mic)
                                            : std::string();
        m_sessions.erase(it);
        m_sessions.emplace(sid, std::move(old));
        if (!same)
        {
            farewell(sid, m_sessions.at(sid).keys.signing);
            end_session(sid);
            r(status::access_denied, {});
            return;
        }
        r(status::success, build_session_setup(m_sessions.at(sid).encrypt ? session_encrypt : 0, token));
        return;
    }
    s.key = std::move(key);
    s.valid = true;
    m_had_session = true;
    s.who.guest = s.guest;
    if (s.guest && !s.mesh_user.empty())
    {
        s.who.guest = false;
        s.who.user = s.mesh_user;
        s.who.account = s.mesh_account;
    }
    uint16_t session_flags = 0;
    if (s.guest)
        session_flags |= session_guest;
    else
    {
        s.keys = derive_keys(m_dialect, s.key, s.preauth, m_cipher);
        // Sealed when the drive says every session is; a client may seal its own requests either way, and is answered
        // sealed then (MS-SMB2 3.3.4.1.4), as Windows and Samba do.
        s.encrypt = m_cfg.encrypt_required && m_cipher != 0 && m_dialect >= dialect_300;
        if (s.encrypt)
            session_flags |= session_encrypt;
    }
    if (m_cfg.encrypt_required && !s.encrypt)
    {
        m_sessions.erase(it);
        r(status::access_denied, {});
        return;
    }
    if (s.binding)
    {
        // A channel is the same user's: the session it joins answers for it from now on, with the key this sign-in
        // made (Channel.SigningKey).
        connection* primary = holder_of(sid);
        const auto ps = primary ? primary->m_sessions.find(sid) : m_sessions.end();
        if (!primary || s.guest || ps->second.who.user != s.who.user || ps->second.who.account != s.who.account)
        {
            m_sessions.erase(it);
            r(status::access_denied, {});
            return;
        }
        m_bind_due = true;
        m_bind_sid = sid;
        m_bind_key = s.keys.signing;
    }
    else if (m_cfg.sessions)
        m_cfg.sessions->by_id[sid] = this;
    // A reconnect names the session it had (PreviousSessionId): the same user's ends here, its durable opens left to
    // this one to reclaim (MS-SMB2 3.3.5.5.3); another user's is not touched.
    if (!s.binding && !s.guest && s.previous && s.previous != sid)
        if (connection* old = holder_of(s.previous))
            if (const auto os = old->m_sessions.find(s.previous);
                os != old->m_sessions.end() && os->second.who.user == s.who.user &&
                os->second.who.account == s.who.account)
                old->end_session(s.previous);
    if (m_cfg.counters && !s.kerberos)
        ++(s.guest ? m_cfg.counters->logins_guest_ok : m_cfg.counters->logins_ntlm_ok);
    std::string mic;
    if (wrapped && !s.guest && !s.mech_types.empty() && (s.mic_due || client_mic))
        mic = ntlm::sign(s.key, ntlm_flags, true, 0, s.mech_types);
    const std::string token = !s.answer_token.empty()
                                  ? spnego::server_resp(spnego::neg_state::accept_completed, s.answer_mech, s.answer_token)
                              : wrapped ? spnego::server_resp(spnego::neg_state::accept_completed, {}, {}, mic)
                                        : std::string();
    r(status::success, build_session_setup(session_flags, token));
}

// ─── Trees and opens ────────────────────────────────────────────────────────

void connection::do_tree_connect(const std::shared_ptr<work>& w, uint64_t sid, std::string_view msg, reply r)
{
    tree_connect_req q;
    session* s = &m_sessions.at(sid);
    if (!parse_tree_connect(msg, q))
    {
        r(status::invalid_parameter, {});
        return;
    }
    if (s->trees.size() >= max_trees)
    {
        r(status::insufficient_resources, {});
        return;
    }
    const std::string name = share_name(q.path);
    tree t;
    t.id = m_next_tree++;
    if (same_name(name, "IPC$"))
        t.ipc = true;
    else
    {
        bool found = false;
        for (fs::share& sh : m_store.shares(s->who))
            // A guest is offered a guest share; a guest sign-in mesh_login made its user's session is that user.
            if (same_name(sh.name, name) && (!s->who.guest || sh.guest_ok))
            {
                t.share = std::move(sh);
                found = true;
                break;
            }
        if (!found)
        {
            r(status::bad_network_name, {});
            return;
        }
    }
    const bool ro = t.ipc || t.share.read_only || (s->guest && !t.share.guest_writes);
    const bool persistent_share = t.share.persistent;
    const uint32_t id = t.id;
    const bool ipc = t.ipc;
    s->trees.emplace(id, std::move(t));
    w->made_tree = id;
    // A share asks a client on the internet to compress what it writes and is answered compressed (MS-SMB2 2.2.10).
    const uint32_t compress = !ipc && m_wan && m_compress_send.algorithm ? shareflag_compress_data : 0;
    // A share whose opens may be persistent is continuously available (MS-SMB2 2.2.10); a cluster's share is a DFS
    // root.
    const bool dfs = !ipc && !m_cfg.dfs_targets.empty();
    const uint32_t caps = (!ipc && persistent_share && m_dialect >= dialect_300 ? share_cap_continuous_availability : 0) |
                          (dfs ? share_cap_dfs : 0);
    r(status::success, build_tree_connect(ipc ? share_pipe : share_disk,
                                          (s->encrypt ? shareflag_encrypt : 0) | compress |
                                              (dfs ? shareflag_dfs | shareflag_dfs_root : 0),
                                          caps, ro ? access_read : access_all));
}

void connection::do_create(const std::shared_ptr<work>& w, const header& h, uint64_t sid, uint32_t tid,
                           std::string_view msg, reply r)
{
    create_req q;
    if (!parse_create(msg, q))
    {
        r(status::invalid_parameter, {});
        return;
    }
    session& s = m_sessions.at(sid);
    tree& t = s.trees.at(tid);
    if (s.opens >= max_opens)
    {
        r(status::insufficient_resources, {});
        return;
    }
    if (t.ipc)
    {
        open_pipe(w, sid, tid, q, std::move(r));
        return;
    }
    // A durable reconnect is its context alone: every other field of the CREATE is ignored (MS-SMB2 3.3.5.9.7;
    // smbtorture smb2.durable-open.reopen2).
    if (create_replay(w, h, sid, q, r) || durable_reconnect(w, sid, tid, q, r))
        return;
    // Rights no object has: bits 9-15 and 21-23 undefined, 26-27 reserved, and ACCESS_SYSTEM_SECURITY, which is a
    // privilege no client of the drive holds.
    if (q.desired_access & 0x0DE0FE00u)
    {
        r(status::access_denied, {});
        return;
    }
    // CreateOptions outside the ones defined (FILE_VALID_OPTION_FLAGS, 0x00FFFFFF) are no request (MS-SMB2 3.3.5.9),
    // nor an impersonation level past delegate, nor a file asked to be a volume label or a device, nor a folder
    // asked to be temporary (MS-FSA 2.1.5.1).
    if ((q.options & 0xFF000000u) || (q.attributes & (attr_volume | attr_device)) ||
        ((q.options & opt_directory) && (q.attributes & attr_temporary)))
    {
        r(status::invalid_parameter, {});
        return;
    }
    if ((q.options & (opt_create_tree_connection | opt_reserve_opfilter)) ||
        ((q.options & opt_open_by_file_id) && !q.file_id))
    {
        r(status::not_supported, {});
        return;
    }
    if (q.impersonation > 3)
    {
        r(status::bad_impersonation_level, {});
        return;
    }
    // To be deleted at its close an open must be granted DELETE (MS-SMB2 3.3.5.9) ...
    if ((q.options & opt_delete_on_close) && !(q.desired_access & (access_delete | access_generic_all | access_maximum)))
    {
        r(status::access_denied, {});
        return;
    }
    // ... and a file written anew read-only cannot be (MS-FSA 2.1.5.1.1); an existing one is judged once it is found.
    if ((q.options & opt_delete_on_close) && (q.attributes & attr_readonly) && q.disposition != disp_open &&
        q.disposition != disp_open_if)
    {
        r(status::cannot_delete, {});
        return;
    }
    // A DFS path (MS-SMB2 3.3.5.9: the request's DFS flag) names the server and the share first.
    if ((h.flags & flag_dfs) && !m_cfg.dfs_targets.empty())
    {
        std::string_view n = q.name;
        while (n.starts_with('\\'))
            n.remove_prefix(1);
        const size_t first = n.find('\\');
        if (first != std::string_view::npos)
        {
            const std::string_view rest = n.substr(first + 1);
            const size_t second = rest.find('\\');
            const std::string_view share = rest.substr(0, second);
            if (share.size() == t.share.name.size() &&
                std::equal(share.begin(), share.end(), t.share.name.begin(), [](char a, char b)
                {
                    return std::tolower(static_cast<unsigned char>(a)) == std::tolower(static_cast<unsigned char>(b));
                }))
                q.name = second == std::string_view::npos ? std::string() : std::string(rest.substr(second + 1));
        }
    }
    // A name is relative to the share: one that begins with a separator is no request (MS-SMB2 3.3.5.9), unless it
    // is a DFS path, whose server and share were taken off above.
    if (!(h.flags & flag_dfs) && !q.file_id && !q.name.empty() && q.name.front() == '\\')
    {
        r(status::invalid_parameter, {});
        return;
    }
    // A file opened by its id: its key looked up first, then the CREATE as if the client had named it, opening only
    // what is there (MS-SMB2 3.3.5.9: no file is made by id).
    if (q.file_id)
    {
        if (q.disposition != disp_open)
        {
            r(status::invalid_parameter, {});
            return;
        }
        auto alive = m_alive;
        const uint64_t fid = q.file_id;
        m_store.key_of_id(s.who, t.share, fid, fs::any_generation, [this, alive, w, h, sid, tid, q, r](fs::fs_err e, std::string key) mutable
        {
            if (!*alive)
                return;
            const auto si = m_sessions.find(sid);
            if (e != fs::fs_err::ok || si == m_sessions.end() || !si->second.trees.contains(tid))
            {
                r(e == fs::fs_err::not_supported ? status::not_supported
                  : e == fs::fs_err::not_found   ? status::object_name_not_found
                                                 : status_of(e), {});
                return;
            }
            // The key as a path under the share, which the rest of the CREATE takes it from.
            const std::string& prefix = si->second.trees.at(tid).share.prefix;
            std::string path = key.substr(prefix.size());
            for (char& c : path)
                if (c == '/')
                    c = '\\';
            if (!path.empty() && path.back() == '\\')
                path.pop_back();
            q.name = std::move(path);
            q.file_id = 0;
            q.options &= ~opt_open_by_file_id;
            do_create_named(w, h, sid, tid, std::move(q), std::move(r));
        });
        return;
    }
    // AAPL kAAPL_RESOLVE_ID: the path of a file ID (an alias a Mac follows), found in fs_index before the CREATE.
    for (const create_context& c : q.contexts)
        if (c.name == "AAPL" && c.data.size() >= 16 && le32(c.data, 0) == 2 && !q.aapl_resolved)
        {
            auto alive = m_alive;
            const fs::share share = t.share;
            m_store.key_of_id(s.who, share, le64(c.data, 8), fs::any_generation, [this, alive, w, h, sid, tid, q, share, r](
                                                                  fs::fs_err e, std::string key) mutable
            {
                if (!*alive)
                    return;
                q.aapl_resolved = true;
                q.aapl_status = e == fs::fs_err::ok ? status::success : status::object_name_not_found;
                if (e == fs::fs_err::ok)
                {
                    std::string path = key.substr(std::min(share.prefix.size(), key.size()));
                    if (!path.empty() && path.back() == '/')
                        path.pop_back();
                    std::replace(path.begin(), path.end(), '/', '\\');
                    q.aapl_path = std::move(path);
                }
                if (!m_sessions.contains(sid) || !m_sessions.at(sid).trees.contains(tid))
                {
                    r(status::network_name_deleted, {});
                    return;
                }
                do_create_named(w, h, sid, tid, std::move(q), std::move(r));
            });
            return;
        }
    do_create_named(w, h, sid, tid, std::move(q), std::move(r));
}

// Apple's AAPL create context (Apple's "SMB 2 and 3" extensions): the server query's answer -- its capabilities, the
// volume's, the model a Finder draws -- or a resolved file ID's path; empty for a command it does not know.
std::string connection::aapl_reply(std::string_view req, const fs::share& share, const create_req& q)
{
    if (req.size() < 8)
        return {};
    const uint32_t cmd = le32(req, 0);
    std::string out;
    put32(out, cmd);
    put32(out, 0);
    if (cmd == 1 && req.size() >= 24)
    {
        const uint64_t asked = le64(req, 8) & 7;
        put64(out, asked);
        // READ_DIR_ATTR and OSX_COPYFILE (no UNIX modes: a mode a Mac reads as its own permissions would say less
        // than the rights do); a resolvable file ID, a FLUSH that syncs (every commit does), case by the share.
        if (asked & 1)
            put64(out, 1 | 2);
        if (asked & 2)
            put64(out, 1 | 4 | (share.case_sensitive ? 2 : 0));
        if (asked & 4)
        {
            std::string model;
            unicode::to_utf16le("Xserve", model);
            put32(out, 0);
            put32(out, static_cast<uint32_t>(model.size()));
            out += model;
            while (out.size() % 8)
                out += '\0';
        }
        m_aapl = true;
        return out;
    }
    if (cmd == 2 && q.aapl_resolved)
    {
        std::string path;
        if (q.aapl_status == status::success)
            unicode::to_utf16le(q.aapl_path, path);
        put32(out, q.aapl_status);
        put32(out, static_cast<uint32_t>(path.size()));
        out += path;
        while (out.size() % 8)
            out += '\0';
        return out;
    }
    return {};
}

void connection::lease_ask(const create_req& q, bool dir, fs::open_ask& ask, lease_ctx& asked, bool& leased,
                           bool& oplock)
{
    leased = oplock = false;
    if (q.oplock == oplock_lease && m_dialect >= dialect_210)
        for (const create_context& c : q.contexts)
            if (c.name == "RqLs" && parse_lease_ctx(c.data, asked))
            {
                leased = true;
                ask.lease.key.assign(reinterpret_cast<const char*>(m_offer.client_guid.data()), 16);
                ask.lease.key.append(reinterpret_cast<const char*>(asked.key.data()), 16);
                ask.lease.want = asked.state & (fs::cache_read | fs::cache_handle | fs::cache_write);
                ask.lease.epoch = asked.epoch;
            }
    if (!leased && (q.oplock == oplock_level2 || q.oplock == oplock_exclusive || q.oplock == oplock_batch) && !dir)
    {
        if (m_oplock_prefix.empty())
            m_oplock_prefix = "o" + random_bytes(8);
        oplock = true;
        ask.lease.key = m_oplock_prefix + std::to_string(m_next_oplock++);
        ask.lease.want = cached_of_oplock(q.oplock);
        ask.lease.level_only = true;
    }
}

void connection::lease_answer(create_resp& a, const open& o, const lease_ctx& asked, bool leased, bool oplock,
                              const fs::open_got& got)
{
    if (leased)
    {
        a.oplock = oplock_lease;
        // In the lease's version, which its first open set: a v1 context on a v2 lease is answered v2, its epoch with
        // it (MS-SMB2 3.3.5.9.11; smbtorture smb2.lease.v2_epoch2).
        lease_ctx l = asked;
        l.v2 = o.lease_v2;
        l.state = got.lease_state;
        l.flags = (got.breaking ? 2 : 0) | (asked.v2 ? asked.flags & lease_flag_parent_key : 0);
        // A parent key the client sent without PARENT_LEASE_KEY_SET is none, and answered as none (MS-SMB2 2.2.14.2.12;
        // smbtorture smb2.lease.v2_flags_parentkey).
        if (!(l.flags & lease_flag_parent_key))
            l.parent = {};
        l.epoch = got.epoch;
        a.contexts.emplace_back("RqLs", build_lease_ctx(l));
    }
    else if (oplock)
        a.oplock = oplock_of_cached(got.lease_state);
}

void connection::route_breaks(const open& o)
{
    if (!o.handle)
        return;
    auto alive = m_alive;
    const uint64_t vid = o.id.volatile_id;
    o.handle->on_break([this, alive, vid](const fs::lease_break& b)
    {
        if (*alive)
            send_break(vid, b);
    });
    // Another shard's open of the file reads what this one wrote once it is committed.
    o.handle->on_flush([this, alive, vid](std::function<void()> done)
    {
        if (!*alive)
        {
            done();
            return;
        }
        commit(vid, [done](uint32_t) { done(); });
    });
}

void connection::create_stream(const std::shared_ptr<work>& w, uint64_t sid, uint32_t tid, create_req q,
                               std::string key, std::string stream, reply r)
{
    session& s = m_sessions.at(sid);
    tree& t = s.trees.at(tid);
    const bool ro = t.share.read_only || (s.who.guest && !t.share.guest_writes);
    // To be deleted at its close is to delete: MAXIMUM_ALLOWED grants no DELETE where the share is read only.
    const bool writes = (q.desired_access & access_writes) || (!ro && (q.desired_access & access_maximum)) ||
                        (q.options & opt_delete_on_close);
    // A named stream is no folder (smbtorture smb2.streams.dir: NOT_A_DIRECTORY, as Windows answers).
    if ((ro && writes) || (q.options & opt_directory))
    {
        r(ro && writes ? status::access_denied : status::not_a_directory, {});
        return;
    }
    const fs::share share = t.share;
    const fs::who who = s.who;
    auto alive = m_alive;
    // The stream once its file is there: what it holds, by the disposition, and the open.
    const auto with_file = [this, alive, w, sid, tid, q, key, stream, share, who, writes, r](fs::node n, bool made)
    {
        // A stream's name is matched in any case and keeps the case it was made in (smbtorture smb2.streams.io, as
        // Windows): the name asked is the one the file has, if it has it.
        m_store.stream_names(who, share, key, [this, alive, w, sid, tid, q, key, stream, share, who, writes, r, n, made](
                                                    fs::fs_err, std::vector<std::string> names)
        {
            if (!*alive)
                return;
            std::string stream_as = stream;
            for (const std::string& have : names)
                if (same_name(have, stream))
                {
                    stream_as = have;
                    break;
                }
            m_store.read_stream(who, share, key, stream_as, [this, alive, w, sid, tid, q, key, stream = stream_as, n,
                                                             writes, made, r](fs::fs_err e, std::string bytes)
            {
                if (!*alive)
                    return;
                const auto si = m_sessions.find(sid);
                if (si == m_sessions.end() || !si->second.trees.contains(tid))
                {
                    r(status::network_name_deleted, {});
                    return;
                }
                if (e != fs::fs_err::ok && e != fs::fs_err::not_found)
                {
                    r(status_of(e), {});
                    return;
                }
                const bool exists = e == fs::fs_err::ok;
                uint32_t action = action_opened;
                bool fresh = false;
                switch (q.disposition)
                {
                    case disp_open:
                        if (!exists)
                        {
                            r(status::object_name_not_found, {});
                            return;
                        }
                        break;
                    case disp_create:
                        if (exists)
                        {
                            r(status::object_name_collision, {});
                            return;
                        }
                        action = action_created;
                        fresh = true;
                        break;
                    case disp_open_if:
                        if (!exists)
                        {
                            action = action_created;
                            fresh = true;
                        }
                        break;
                    case disp_overwrite:
                        if (!exists)
                        {
                            r(status::object_name_not_found, {});
                            return;
                        }
                        action = action_overwritten;
                        fresh = true;
                        break;
                    case disp_overwrite_if:
                    case disp_supersede:
                        action = exists ? (q.disposition == disp_supersede ? action_superseded : action_overwritten)
                                        : action_created;
                        fresh = true;
                        break;
                    default:
                        r(status::invalid_parameter, {});
                        return;
                }
                if (fresh && !writes)
                {
                    r(status::access_denied, {});
                    return;
                }
                (void)made;
                open o;
                o.id = {persistent_id(), m_next_open};
                ++m_next_open;
                o.session = sid;
                o.tree = tid;
                o.key = key;
                o.stream = stream;
                o.writable = writes;
                o.access = q.desired_access;
                o.delete_on_close = q.options & opt_delete_on_close;
                o.n = n;
                if (fresh)
                    bytes.clear();
                if (!stream_room(bytes.size()))
                {
                    r(status::insufficient_resources, {});
                    return;
                }
                o.stream_bytes = std::move(bytes);
                o.n.size = o.stream_bytes.size();
                // A stream made, or made empty, is one at its close even when nothing is written to it.
                o.dirty = fresh;
                // Its entry of the table: share modes among the opens of this stream, and a lease or an oplock of its
                // own beside the file's (smbtorture smb2.lease.request, smb2.oplock.stream1 and batch26). It does not
                // wait for the breaks it makes: they go out and the open goes on, as an NFS one does.
                fs::open_ask ask;
                ask.uses = fs::uses_of_access(q.desired_access, writes) | (fresh ? fs::use_write : 0);
                ask.shares = q.share_access & fs::use_all;
                ask.overwrite = fresh && exists;
                ask.not_stat = (q.desired_access & ~stat_access) != 0;
                ask.not_stat_oplock = (q.desired_access & ~stat_access_oplock) != 0;
                ask.may_wait = false;
                ask.stream = stream;
                lease_ctx asked;
                bool leased = false, oplock = false;
                lease_ask(q, false, ask, asked, leased, oplock);
                auto op = std::make_shared<open>(std::move(o));
                const fs::share sh = si->second.trees.at(tid).share;
                m_store.open(si->second.who, sh, key, ask,
                             [this, alive, w, q, op, action, writes, asked, leased, oplock, r, sh,
                              swho = si->second.who](fs::fs_err oe, std::shared_ptr<fs::handle> hd, fs::open_got got)
                {
                    if (!*alive)
                    {
                        if (hd)
                            hd->closing([](bool, bool) {});
                        return;
                    }
                    if (oe != fs::fs_err::ok)
                    {
                        r(status_of(oe), {});
                        return;
                    }
                    open& o = *op;
                    o.handle = std::move(hd);
                    o.leased = leased;
                    o.oplock = oplock && got.lease_state;
                    o.lease = asked;
                    o.lease.epoch = got.epoch;
                    o.lease_v2 = asked.v2;
                    o.cached = got.lease_state;
                    o.client_guid.assign(reinterpret_cast<const char*>(m_offer.client_guid.data()), 16);
                    create_resp a;
                    a.action = action;
                    a.basics = basics_of(o.n);
                    a.id = o.id;
                    lease_answer(a, o, asked, leased, oplock, got);
                    for (const create_context& c : q.contexts)
                        if (c.name == "MxAc")
                        {
                            std::string d;
                            put32(d, 0);
                            put32(d, writes ? access_read | access_writes : access_read);
                            a.contexts.emplace_back("MxAc", d);
                        }
                    w->last_id = o.id;
                    route_breaks(o);
                    const std::string skey = o.key, sname = o.stream;
                    keep_open(std::move(o));
                    // A stream made is one from its CREATE on, empty until written: its file's stream list names it
                    // while it is open (smbtorture smb2.streams.names lists three it holds open). Its bytes follow at
                    // its close as before.
                    if (action == action_created)
                    {
                        m_store.write_stream(swho, sh, skey, sname, {}, false, [this, alive, a, r](fs::fs_err we)
                        {
                            if (*alive)
                                r(we == fs::fs_err::ok ? status::success : status_of(we),
                                  we == fs::fs_err::ok ? build_create(a) : std::string{});
                        });
                        return;
                    }
                    r(status::success, build_create(a));
                });
            });
        });
    };
    m_store.stat(who, share, key, [this, alive, q, key, share, who, writes, with_file, r](fs::node n)
    {
        if (!*alive)
            return;
        if (n.err == fs::fs_err::ok && n.directory)
        {
            // A folder's streams are not kept.
            r(q.disposition == disp_open ? status::object_name_not_found : status::access_denied, {});
            return;
        }
        if (n.err == fs::fs_err::ok)
        {
            with_file(n, false);
            return;
        }
        if (n.err != fs::fs_err::not_found)
        {
            r(status_of(n.err), {});
            return;
        }
        // A stream made on no file makes the file, empty, as NTFS does.
        if (q.disposition == disp_open || q.disposition == disp_overwrite || !writes)
        {
            r(status::object_name_not_found, {});
            return;
        }
        m_store.stage(who, share, key, false, [this, alive, who, share, key, with_file, r](fs::fs_err e,
                                                                                         std::shared_ptr<fs::staging> st)
        {
            if (!*alive)
                return;
            if (e != fs::fs_err::ok || !st)
            {
                r(status_of(e != fs::fs_err::ok ? e : fs::fs_err::io), {});
                return;
            }
            st->commit([this, alive, who, share, key, with_file, r, st](fs::fs_err ce)
            {
                if (!*alive)
                    return;
                if (ce != fs::fs_err::ok)
                {
                    r(status_of(ce), {});
                    return;
                }
                m_store.stat(who, share, key, [alive, with_file](fs::node n2)
                {
                    if (*alive)
                        with_file(n2, true);
                });
            });
        });
    });
}

void connection::stream_list(open& o, std::function<void(uint32_t, std::string)> cb)
{
    const fs::share* sh = share_of(o);
    if (!sh)
    {
        cb(status::file_closed, {});
        return;
    }
    const fs::who who = who_of(o);
    const fs::share share = *sh;
    const std::string key = o.key;
    const uint64_t own = o.staging ? o.staging->size() : o.n.size;
    auto alive = m_alive;
    m_store.stream_names(who, share, key, [this, alive, who, share, key, own, cb](fs::fs_err e,
                                                                                 std::vector<std::string> names)
    {
        if (!*alive)
            return;
        // FILE_STREAM_INFORMATION entries, 8-byte aligned, each NextEntryOffset set once the next is there.
        struct state
        {
            std::vector<std::pair<std::string, uint64_t>> got;
            std::vector<std::string> left;
        };
        auto stt = std::make_shared<state>();
        stt->got.emplace_back("::$DATA", own);
        if (e == fs::fs_err::ok)
            stt->left = std::move(names);
        auto next = std::make_shared<std::function<void()>>();
        std::weak_ptr<std::function<void()>> wnext = next;
        *next = [this, alive, who, share, key, stt, cb, wnext]()
        {
            auto self = wnext.lock();
            if (stt->left.empty())
            {
                std::string out;
                size_t last = std::string::npos;
                for (const auto& [name, size] : stt->got)
                {
                    std::string wname;
                    if (!unicode::to_utf16le(name, wname))
                        continue;
                    while (out.size() % 8)
                        out += '\0';
                    if (last != std::string::npos)
                        for (int i = 0; i < 4; ++i)
                            out[last + static_cast<size_t>(i)] =
                                static_cast<char>(((out.size() - last) >> (8 * i)) & 0xff);
                    last = out.size();
                    put32(out, 0);
                    put32(out, static_cast<uint32_t>(wname.size()));
                    put64(out, size);
                    put64(out, (size + 4095) & ~uint64_t{4095});
                    out += wname;
                }
                cb(status::success, std::move(out));
                return;
            }
            const std::string name = stt->left.back();
            stt->left.pop_back();
            m_store.read_stream(who, share, key, name, [alive, stt, name, self](fs::fs_err re, std::string bytes)
            {
                if (!*alive)
                    return;
                if (re == fs::fs_err::ok)
                    stt->got.emplace_back(":" + name + ":$DATA", bytes.size());
                if (self)
                    (*self)();
            });
        };
        (*next)();
    });
}

void connection::create_recycled(const std::shared_ptr<work>& w, uint64_t sid, uint32_t tid, create_req q,
                                 std::string key, bool view_root, reply r)
{
    // Nothing is made or written in the view: a file there is read, restored by a rename out of it, or purged by a
    // delete.
    if (q.disposition != disp_open ||
        (q.desired_access & access_writes & ~(access_delete | uint32_t{0x100} | uint32_t{0x80})))
    {
        r(status::access_denied, {});
        return;
    }
    session& s = m_sessions.at(sid);
    const fs::share share = s.trees.at(tid).share;
    if ((share.read_only || (s.who.guest && !share.guest_writes)) && (q.desired_access & (access_delete | access_maximum | access_generic_all)))
    {
        r(status::access_denied, {});
        return;
    }
    const fs::who who = s.who;
    auto alive = m_alive;
    const auto opened = [this, w, sid, tid, q, share, r](std::string k, bool dir, fs::node n, std::string version_id)
    {
        const auto si = m_sessions.find(sid);
        if (si == m_sessions.end() || !si->second.trees.contains(tid))
        {
            r(status::network_name_deleted, {});
            return;
        }
        if (dir ? (q.options & opt_non_directory) != 0 : (q.options & opt_directory) != 0)
        {
            r(dir ? status::file_is_a_directory : status::not_a_directory, {});
            return;
        }
        open o;
        o.id = {persistent_id(), m_next_open};
        ++m_next_open;
        o.session = sid;
        o.tree = tid;
        o.key = dir && !k.empty() && k.back() != '/' ? k + "/" : k;
        o.directory = dir;
        o.access = q.desired_access;
        o.recycled = true;
        o.version_id = std::move(version_id);
        o.delete_on_close = !dir && (q.options & opt_delete_on_close);
        o.n = n;
        o.n.err = fs::fs_err::ok;
        o.n.directory = dir;
        if (!o.n.file_id)
            o.n.file_id = fs::default_file_id(share.bucket, o.key);
        create_resp a;
        a.action = action_opened;
        a.basics = basics_of(o.n);
        a.id = o.id;
        w->last_id = o.id;
        keep_open(std::move(o));
        r(status::success, build_create(a));
    };
    if (view_root || (q.options & opt_directory))
    {
        opened(key, true, {}, {});
        return;
    }
    // A file of the view is one whose latest version is a delete marker, opened as the version behind it.
    m_store.versions(who, share, key, [this, alive, who, share, key, opened, r](fs::fs_err e,
                                                                                std::vector<fs::version_entry> vs)
    {
        if (!*alive)
            return;
        if (e == fs::fs_err::ok && !vs.empty() && vs.front().deleted)
            for (const fs::version_entry& v : vs)
                if (!v.deleted)
                {
                    fs::node n;
                    n.size = v.size;
                    n.mtime_ms = v.mtime_ms;
                    n.etag = v.etag;
                    opened(key, false, n, v.id);
                    return;
                }
        if (e == fs::fs_err::access)
        {
            r(status::access_denied, {});
            return;
        }
        // A folder of the view when anything removed lies under it.
        m_store.removed(who, share, key + "/", [alive, key, opened, r](fs::fs_err le,
                                                                        std::vector<std::pair<std::string, fs::version_entry>> got)
        {
            if (!*alive)
                return;
            if (le == fs::fs_err::ok && !got.empty())
                opened(key, true, {}, {});
            else
                r(status::object_name_not_found, {});
        });
    });
}

void connection::create_at_time(const std::shared_ptr<work>& w, uint64_t sid, uint32_t tid, create_req q,
                                std::string key, int64_t at_ms, reply r)
{
    // Read only, and only what was there: nothing is made or changed in the past -- refused once found, so a time
    // with nothing of the name is not found whatever was asked (MS-SMB2 3.3.5.9.4, smbtorture smb2.create.blob).
    const bool writing =
        q.disposition != disp_open || (q.desired_access & access_writes) || (q.options & opt_delete_on_close);
    session& s = m_sessions.at(sid);
    const fs::share share = s.trees.at(tid).share;
    const fs::who who = s.who;
    auto alive = m_alive;
    // A folder as it was: opened as one, its listing what list_at gives at the time.
    const auto folder = [this, alive, w, sid, tid, q, key, share, at_ms, writing, r]()
    {
        const auto si = m_sessions.find(sid);
        if (si == m_sessions.end() || !si->second.trees.contains(tid))
        {
            r(status::network_name_deleted, {});
            return;
        }
        if (writing)
        {
            r(status::media_write_protected, {});
            return;
        }
        if (q.options & opt_non_directory)
        {
            r(status::file_is_a_directory, {});
            return;
        }
        open o;
        o.id = {persistent_id(), m_next_open};
        ++m_next_open;
        o.session = sid;
        o.tree = tid;
        o.key = !key.empty() && key.back() != '/' ? key + "/" : key;
        o.directory = true;
        o.access = q.desired_access;
        o.at_ms = at_ms;
        o.n.err = fs::fs_err::ok;
        o.n.directory = true;
        o.n.mtime_ms = at_ms;
        o.n.file_id = fs::default_file_id(share.bucket, o.key);
        create_resp a;
        a.action = action_opened;
        a.basics = basics_of(o.n);
        a.basics.attributes |= attr_readonly;
        a.id = o.id;
        w->last_id = o.id;
        keep_open(std::move(o));
        r(status::success, build_create(a));
    };
    if (key == share.prefix || (q.options & opt_directory))
    {
        folder();
        return;
    }
    m_store.version_at(who, share, key, at_ms, [this, alive, w, sid, tid, q, key, share, who, at_ms, folder, writing,
                                                 r](fs::fs_err e, fs::version_entry v, fs::node n)
    {
        if (!*alive)
            return;
        const auto si = m_sessions.find(sid);
        if (si == m_sessions.end() || !si->second.trees.contains(tid))
        {
            r(status::network_name_deleted, {});
            return;
        }
        // No file of the name then: a folder of it, when anything was kept under it.
        if (e == fs::fs_err::not_found)
        {
            m_store.list_at(who, share, key + "/", at_ms, 1, [alive, folder, r](fs::fs_err le, std::vector<fs::entry> page)
            {
                if (!*alive)
                    return;
                if (le == fs::fs_err::ok && !page.empty())
                    folder();
                else
                    r(status::object_name_not_found, {});
            });
            return;
        }
        if (e != fs::fs_err::ok)
        {
            r(status_of(e), {});
            return;
        }
        if (q.options & opt_directory)
        {
            r(status::not_a_directory, {});
            return;
        }
        if (writing)
        {
            r(status::media_write_protected, {});
            return;
        }
        open o;
        o.id = {persistent_id(), m_next_open};
        ++m_next_open;
        o.session = sid;
        o.tree = tid;
        o.key = key;
        o.access = q.desired_access;
        o.n = n;
        o.at_ms = at_ms;
        o.version_id = v.id;
        create_resp a;
        a.action = action_opened;
        a.basics = basics_of(n);
        a.id = o.id;
        // Answered as a file of a read-only past: its attributes say so.
        a.basics.attributes |= attr_readonly;
        for (const create_context& c : q.contexts)
            if (c.name == "MxAc")
            {
                std::string d;
                put32(d, 0);
                put32(d, access_read);
                a.contexts.emplace_back("MxAc", d);
            }
        w->last_id = o.id;
        keep_open(std::move(o));
        r(status::success, build_create(a));
    });
}

void connection::do_create_named(const std::shared_ptr<work>& w, const header& h, uint64_t sid, uint32_t tid,
                                 create_req q, reply r)
{
    session& s = m_sessions.at(sid);
    tree& t = s.trees.at(tid);
    const bool want_dir = q.options & opt_directory;
    std::string key, path;
    // A "@GMT-..." component anywhere in the path names the time the rest is opened at, as a TWrp context does.
    int64_t gmt_ms = 0;
    bool at_gmt = false;
    std::string stream;
    const bool posix = posix_asked(q);
    fs::fs_err pe = posix ? posix_path(q.name, path) : fs::windows_path(q.name, path, stream);
    // A name's unnamed data stream (`name::$DATA`) is a file's, never a folder's: asked as a folder it is
    // NOT_A_DIRECTORY, and a folder's is FILE_IS_A_DIRECTORY (smbtorture smb2.streams.dir, as Windows answers).
    if (!posix && pe == fs::fs_err::ok && stream.empty() && q.name.size() >= 7)
    {
        std::string tail;
        if (unicode::fold(std::string_view(q.name).substr(q.name.size() - 7), tail) && tail == "::$data")
        {
            if (q.options & opt_directory)
            {
                r(status::not_a_directory, {});
                return;
            }
            q.options |= opt_non_directory;
        }
    }
    // The recycle view: its first name, in any case, and what lies under it as the keys it shows.
    bool recycled = false;
    if (pe == fs::fs_err::ok && !t.share.recycle.empty())
    {
        const size_t slash = path.find('/');
        std::string first, view;
        if (unicode::fold(std::string_view(path).substr(0, slash), first) && unicode::fold(t.share.recycle, view) &&
            first == view)
        {
            recycled = true;
            path = slash == std::string::npos ? std::string() : path.substr(slash + 1);
        }
    }
    if (pe == fs::fs_err::ok)
    {
        at_gmt = fs::strip_gmt_token(path, '/', gmt_ms);
        pe = fs::path_to_key(path, '/', t.share.prefix, false, key);
    }
    if (pe != fs::fs_err::ok)
    {
        r(status_of(pe), {});
        return;
    }
    // A stream of a file in the past or in the recycle view is not kept.
    if (!stream.empty() && (recycled || at_gmt ||
                            std::any_of(q.contexts.begin(), q.contexts.end(),
                                        [](const create_context& c) { return c.name == "TWrp"; })))
    {
        r(status::object_name_not_found, {});
        return;
    }
    if (recycled)
    {
        create_recycled(w, sid, tid, std::move(q), std::move(key), path.empty(), std::move(r));
        return;
    }
    if (!stream.empty())
    {
        if (key == t.share.prefix)
        {
            r(status::object_name_invalid, {});
            return;
        }
        create_stream(w, sid, tid, std::move(q), std::move(key), std::move(stream), std::move(r));
        return;
    }
    const bool ro = t.share.read_only || (s.who.guest && !t.share.guest_writes);
    const bool writes = (q.desired_access & access_writes) || (!ro && (q.desired_access & access_maximum));
    // To be deleted at its close is to delete: MAXIMUM_ALLOWED grants no DELETE where the share is read only, so the
    // option the check above let through with it is refused here (audit full-1 H2).
    if (ro && (writes || (q.options & opt_delete_on_close)))
    {
        r(status::access_denied, {});
        return;
    }
    // The script's on_file: whether the file may be opened as asked, before anything is looked at.
    if (!q.hooked && m_store.hooks_files())
    {
        q.hooked = true;
        fs::backing::file_ask a;
        a.key = key;
        a.write = writes;
        a.remove = (q.desired_access & access_delete) || (q.options & opt_delete_on_close);
        a.create = q.disposition != disp_open;
        a.directory = want_dir;
        auto alive = m_alive;
        m_store.admit_file(s.who, t.share, a, [this, alive, w, h, sid, tid, q, r](bool allowed) mutable
        {
            if (!*alive)
                return;
            if (!allowed || !m_sessions.contains(sid) || !m_sessions.at(sid).trees.contains(tid))
            {
                r(allowed ? status::network_name_deleted : status::access_denied, {});
                return;
            }
            do_create_named(w, h, sid, tid, std::move(q), std::move(r));
        });
        return;
    }
    // A Security Descriptor given with the CREATE (SecD) is taken as SET_INFO takes one: only when it says what the
    // rights already do. It is checked first, then the CREATE goes on without it.
    for (auto it = q.contexts.begin(); it != q.contexts.end(); ++it)
        if (it->name == "SecD")
        {
            security_desc asked;
            if (!parse_security(it->data, asked))
            {
                r(status::invalid_security_descr, {});
                return;
            }
            const uint32_t parts = (asked.has_owner ? sec_owner : 0) | (asked.has_group ? sec_group : 0) |
                                   (asked.has_dacl ? sec_dacl : 0);
            q.contexts.erase(it);
            auto alive = m_alive;
            m_store.rights(s.who, t.share, key, [this, alive, w, h, sid, tid, q, asked, parts, dir = want_dir, r](
                                                    fs::fs_err e, fs::rights_view v) mutable
            {
                if (!*alive)
                    return;
                if (!m_sessions.contains(sid) || !m_sessions.at(sid).trees.contains(tid))
                {
                    r(status::network_name_deleted, {});
                    return;
                }
                if (e != fs::fs_err::ok || !same_security(asked, computed_security(v, dir), parts))
                {
                    r(e != fs::fs_err::ok ? status_of(e) : status::access_denied, {});
                    return;
                }
                do_create_named(w, h, sid, tid, std::move(q), std::move(r));
            });
            return;
        }
    if (at_gmt)
    {
        create_at_time(w, sid, tid, std::move(q), std::move(key), gmt_ms, std::move(r));
        return;
    }
    // A file as it was at a time (Previous Versions, MS-SMB2 2.2.13.2.7): the TWrp context's FILETIME.
    for (const create_context& c : q.contexts)
        if (c.name == "TWrp" && c.data.size() >= 8)
        {
            const int64_t at_ms = fs::ms_of_filetime(le64(c.data, 0));
            create_at_time(w, sid, tid, std::move(q), std::move(key), at_ms, std::move(r));
            return;
        }
    const held<fs::share> share{std::make_shared<const fs::share>(t.share)};
    const held<fs::who> who{std::make_shared<const fs::who>(s.who)};
    auto alive = m_alive;
    // What the CREATE does once it knows the key and what is there; the key may be another spelling of the one asked
    // for, when the name was not there as written and the share ignores case.
    auto decide = [this, alive, w, h, q, sid, tid, share, who, want_dir, writes, ro, r](std::string key, fs::node n) mutable
    {
        if (!*alive)
            return;
        const bool root = key == share->prefix;
        if (root)
        {
            n.err = fs::fs_err::ok;
            n.directory = true;
        }
        const bool exists = n.err == fs::fs_err::ok;
        if (n.err != fs::fs_err::ok && n.err != fs::fs_err::not_found)
        {
            r(status_of(n.err), {});
            return;
        }
        if (exists && n.directory && (q.options & opt_non_directory))
        {
            r(status::file_is_a_directory, {});
            return;
        }
        if (exists && !n.directory && want_dir)
        {
            r(status::not_a_directory, {});
            return;
        }
        // A symbolic link is opened itself only when asked for (FILE_OPEN_REPARSE_POINT); otherwise the client is
        // told where it goes and follows it -- the server never does.
        if (exists && !n.link.empty() && !(q.options & opt_open_reparse_point))
        {
            r(status::stopped_on_symlink, symlink_error(n.link, m_dialect));
            return;
        }
        uint32_t action = action_opened;
        bool fresh = false;
        switch (q.disposition)
        {
            case disp_open:
                if (!exists)
                {
                    r(status::object_name_not_found, {});
                    return;
                }
                break;
            case disp_create:
                if (exists)
                {
                    r(status::object_name_collision, {});
                    return;
                }
                action = action_created;
                fresh = true;
                break;
            case disp_open_if:
                if (!exists)
                {
                    action = action_created;
                    fresh = true;
                }
                break;
            case disp_overwrite:
                if (!exists)
                {
                    r(status::object_name_not_found, {});
                    return;
                }
                action = action_overwritten;
                fresh = true;
                break;
            case disp_overwrite_if:
            case disp_supersede:
                action = exists ? (q.disposition == disp_supersede ? action_superseded : action_overwritten)
                                : action_created;
                fresh = true;
                break;
            default:
                r(status::invalid_parameter, {});
                return;
        }
        if (fresh && exists && n.directory)
        {
            r(status::file_is_a_directory, {});
            return;
        }
        // A share that is read only makes nothing, whatever the disposition asked.
        if (ro && fresh)
        {
            r(status::access_denied, {});
            return;
        }
        const auto opened = [this, alive, w, h, q, key, sid, tid, share, who, action, writes, ro, r](
                                fs::node n2, bool fresh2, bool dir)
        {
            // A read-only file is not opened to be deleted (MS-FSA 2.1.5.1.2.1), as Windows and Samba refuse it.
            if (!dir && !fresh2 && (q.options & opt_delete_on_close) && (basics_of(n2).attributes & attr_readonly))
            {
                r(status::cannot_delete, {});
                return;
            }
            // A hidden or system file is overwritten only by a CREATE that asks it to stay so (MS-FSA 2.1.5.1.2.1,
            // smbtorture smb2.dosmode).
            if (!dir && n2.err == fs::fs_err::ok &&
                (q.disposition == disp_supersede || q.disposition == disp_overwrite || q.disposition == disp_overwrite_if))
                if (const uint32_t had = basics_of(n2).attributes & (attr_hidden | attr_system);
                    had & ~q.attributes)
                {
                    r(status::access_denied, {});
                    return;
                }
            // The share modes first: what another open refuses, or refuses it, is a sharing violation.
            const std::string held = dir && !key.empty() && key.back() != '/' ? key + "/" : key;
            fs::open_ask ask;
            // Share modes see what the open was granted (smbtorture smb2.sharemode); an existing file it empties is
            // written by it all the same, which another shard's open flushes for (a file made new is committed at
            // its CREATE, so there is nothing to flush of it).
            ask.uses = fs::uses_of_access(q.desired_access, !ro) |
                       (fresh2 && !dir && action != action_created ? fs::use_write : 0);
            ask.shares = q.share_access & fs::use_all;
            ask.overwrite = fresh2 && !dir;
            ask.directory = dir;
            ask.not_stat = (q.desired_access & ~stat_access) != 0;
            ask.not_stat_oplock = (q.desired_access & ~stat_access_oplock) != 0;
            ask.delete_on_close = !dir && (q.options & opt_delete_on_close);
            // A name it found free is the first CREATE's that the table enters: another made at once is refused or
            // opened (smbtorture smb2.create.multi, smb2.create.mkdir-dup).
            ask.new_name = action == action_created;
            ask.only_new = q.disposition == disp_create;
            // A CREATE may wait anywhere in its compound: the related requests after it wait with it.
            ask.may_wait = true;
            lease_ctx asked;
            bool leased = false, oplock = false;
            lease_ask(q, dir, ask, asked, leased, oplock);
            // An application instance (MS-SMB2 3.3.5.9.13, .15): the open another client made of this file under the
            // same AppInstanceId is closed first, or this CREATE refused where that one's version is not older.
            open app;
            app.client_guid.assign(reinterpret_cast<const char*>(m_offer.client_guid.data()), 16);
            if (m_dialect >= dialect_300 && !dir)
                for (const create_context& c : q.contexts)
                {
                    if (c.name == std::string_view("\x45\xBC\xA6\x6A\xEF\xA7\xF7\x4A\x90\x08\xFA\x46\x2E\x14\x4D\x74", 16) &&
                        c.data.size() >= 20 && c.data.substr(4, 16).find_first_not_of('\0') != std::string_view::npos)
                        app.app_id.assign(c.data.substr(4, 16));
                    else if (c.name == std::string_view("\xB9\x82\xD0\xB7\x3B\x56\x07\x4F\xA0\x7B\x52\x4A\x81\x16\xA0\x10", 16) &&
                             c.data.size() >= 24 && m_dialect >= dialect_311)
                    {
                        app.app_versioned = true;
                        app.app_high = le64(c.data, 8);
                        app.app_low = c.data.size() >= 24 ? le64(c.data, 16) : 0;
                    }
                }
            // Shard 0's table closes the other clients' opens of the instance, every shard's, parked ones too.
            ask.app = app.app_id;
            ask.app_versioned = app.app_versioned;
            ask.app_high = app.app_high;
            ask.app_low = app.app_low;
            ask.client = app.client_guid;
            // A folder's lease (directory leasing, 3.0 and up) is a v2 lease of reads and handles; the open table grants
            // no write caching on one. An oplock of a folder there is none of.
            leased = leased && (!dir || (asked.v2 && m_dialect >= dialect_300));
            // Asked again, under the async id it went to, each time a lease it waits on changes.
            auto attempt = std::make_shared<std::function<void(uint64_t)>>();
            std::weak_ptr<std::function<void(uint64_t)>> again = attempt;
            *attempt = [this, alive, w, h, q, key, sid, tid, share, who, action, writes, ro, r, n2, fresh2, dir, held,
                        ask, asked, leased, oplock, again, app](uint64_t aid)
            {
            const auto answer = [this, aid, r](uint32_t st, std::string body)
            {
                if (aid)
                    complete(aid, st, std::move(body));
                else
                    r(st, std::move(body));
            };
            fs::open_ask asking = ask;
            asking.waited = aid != 0;
            m_store.open(who, share, held, asking,
                         [this, alive, w, h, q, key, sid, tid, share, who, action, writes, ro, answer, r, n2, fresh2,
                          dir, asked, leased, oplock, aid, ask, app, keep = again.lock()](fs::fs_err e,
                                                                              std::shared_ptr<fs::handle> hd,
                                                                              fs::open_got got)
            {
            if (!*alive)
                return;
            if (e == fs::fs_err::breaking)
            {
                if (aid)
                {
                    if (const auto p = m_pending.find(aid); p != m_pending.end())
                    {
                        p->second.trying = false;
                        if (p->second.again)
                            retry_locks();
                    }
                    return;
                }
                // It waits for the break, answered STATUS_PENDING now and for good once the holder lets go.
                const uint64_t id = m_next_async++;
                waiting p;
                p.req = h;
                p.sealed = w->sealed;
                p.channel = w->channel;
                p.retry = keep;
                m_pending.emplace(id, std::move(p));
                w->async_id = id;
                w->went_async.push_back(id);
                r(status::pending, {});
                return;
            }
            if (e != fs::fs_err::ok)
            {
                answer(status_of(e), {});
                return;
            }
            // A CREATE cancelled while it waited keeps nothing it was given.
            if (aid && !m_pending.contains(aid))
                return;
            // What another shard wrote and committed for this open is the file it answers with.
            fs::node now = n2;
            if (got.sized && !dir)
            {
                now.size = got.size;
                now.mtime_ms = got.mtime_ms;
                now.mtime_sub_ns = got.mtime_sub_ns;
            }
            // And another open of this shard writing it has its staging's size.
            if (uint64_t staged = 0; !dir && hd && hd->staged_size(staged))
                now.size = staged;
            open o;
            o.handle = std::move(hd);
            o.id = {persistent_id(), m_next_open};
            ++m_next_open;
            o.session = sid;
            o.tree = tid;
            o.key = dir && !key.empty() && key.back() != '/' ? key + "/" : key;
            o.directory = dir;
            o.writable = writes || fresh2;
            o.access = q.desired_access;
            o.delete_on_close = q.options & opt_delete_on_close;
            o.fresh = fresh2 && !dir;
            o.dirty = o.fresh;
            o.n = now;
            o.leased = leased;
            o.oplock = oplock && got.lease_state;
            o.lease = asked;
            o.lease.epoch = got.epoch;
            o.lease_v2 = asked.v2;
            o.posix = posix_asked(q);
            if (o.posix)
                m_store.ids_of(who, o.posix_uid, o.posix_gid);
            // An open of the same lease is told as that lease was made (v1 or v2): found by its key, not by every open.
            if (leased)
                if (const auto li = m_lease_opens.find(lease_index_key(asked)); li != m_lease_opens.end())
                    if (const auto x = m_opens.find(li->second.front()); x != m_opens.end())
                        o.lease_v2 = x->second.lease_v2;
            o.cached = got.lease_state;
            o.channel_seq = m_dialect >= dialect_300 ? static_cast<uint16_t>(h.status & 0xFFFF) : 0;
            o.client_guid = app.client_guid;
            o.persist_user = who->user;
            o.persist_share = share->name;
            o.app_id = app.app_id;
            o.app_versioned = app.app_versioned;
            o.app_high = app.app_high;
            o.app_low = app.app_low;
            // An id that is the same for the key at every open, which a client takes for its inode number; a file
            // this CREATE makes has its own, which its commit keeps (8.2.1), so a rename before it keeps it too.
            if (action == action_created && !dir)
            {
                // Its creation time is the one it shows now, which keep_open() would give it, and its commit keeps.
                if (!(o.n.times_set & fs::time_created))
                {
                    o.n.created_ft = static_cast<int64_t>(fs::filetime_of_ms(o.n.mtime_ms) + o.n.mtime_sub_ns / 100);
                    o.n.times_set |= fs::time_created;
                }
                o.n.file_id = m_store.new_file_id(share, o.key, o.n.created_ft);
            }
            if (!o.n.file_id)
                o.n.file_id = stable_id(share->bucket, o.key);
            // Durable (MS-SMB2 3.3.5.9.6, 3.3.5.9.10): a file whose client caches its handle (a lease with H, a batch
            // oplock) is kept through a lost connection when asked, under a persistent id no other open shares.
            std::string durable_ctx_name, durable_ctx;
            // Persistent (MS-SMB2 3.3.5.9.10): asked on a share that is continuously available, granted whatever
            // the client caches.
            bool persistent = false;
            for (const create_context& c : q.contexts)
                if (c.name == "DH2Q" && c.data.size() >= 32 && (le32(c.data, 4) & 2) && share->persistent)
                    persistent = true;
            if (m_cfg.durable && !dir && !o.stream.size() &&
                (persistent || (leased && (got.lease_state & fs::cache_handle)) ||
                 (!leased && oplock && oplock_of_cached(got.lease_state) == oplock_batch)))
            {
                for (const create_context& c : q.contexts)
                    if (c.name == "DH2Q" && c.data.size() >= 32)
                    {
                        const uint32_t asked_ms = le32(c.data, 0);
                        o.durable = true;
                        o.durable_ms = asked_ms ? std::min<uint32_t>(asked_ms, 300000) : (persistent ? 120000 : 60000);
                        o.create_guid.assign(c.data.substr(16, 16));
                        o.persistent = persistent;
                        o.share_access = q.share_access;
                        o.fs_lease_key = ask.lease.key;
                        durable_ctx_name = "DH2Q";
                        put32(durable_ctx, o.durable_ms);
                        put32(durable_ctx, persistent ? 2 : 0);
                        break;
                    }
                    else if (c.name == "DHnQ" && c.data.size() >= 16)
                    {
                        o.durable = true;
                        o.durable_ms = 60000;
                        durable_ctx_name = "DHnQ";
                        durable_ctx.assign(8, '\0');
                        break;
                    }
            }
            // A file the CREATE makes or overwrites takes the attributes it asked, ARCHIVE among them (MS-FSA
            // 2.1.5.1.2.1); NORMAL alone is none.
            uint32_t asked_attrs = 0;
            if (o.fresh && !dir)
                if (const uint32_t want = q.attributes & (attr_readonly | attr_hidden | attr_system | attr_archive |
                                                          attr_temporary | attr_offline | attr_not_content_indexed))
                {
                    asked_attrs = want | attr_archive;
                    now.has_attrs = o.n.has_attrs = true;
                    now.attrs = o.n.attrs = asked_attrs;
                }
            create_resp a;
            a.action = got.existed && action == action_created ? action_opened : action;
            a.basics = basics_of(now);
            a.id = o.id;
            if (o.durable)
                a.contexts.emplace_back(durable_ctx_name, durable_ctx);
            if (o.persistent)
                persist(o);
            // AlSi: the room a new file asked for is what it is said to take until it is written (no space is held:
            // a file's bytes go to a staging file that grows as they come).
            for (const create_context& c : q.contexts)
                if (c.name == "AlSi" && c.data.size() >= 8 && o.fresh && !o.directory)
                {
                    o.allocation = (le64(c.data, 0) + 4095) & ~uint64_t{4095};
                    a.basics.allocation = std::max(a.basics.allocation, o.allocation);
                }
            // The POSIX create context's answer: links, reparse tag, mode, the owner's and its group's Unix SIDs.
            if (posix_asked(q))
            {
                info_entry pe;
                pe.directory = dir;
                pe.reparse_tag = n2.link.empty() ? 0 : reparse_tag_symlink;
                pe.posix_mode = dir ? (ro ? 0555 : 0755) : (ro ? 0444 : 0644);
                m_store.ids_of(who, pe.uid, pe.gid);
                a.contexts.emplace_back(std::string(posix_guid), posix_tail(pe));
            }
            lease_answer(a, o, asked, leased, oplock, got);
            for (const create_context& c : q.contexts)
            {
                if (c.name == "MxAc")
                {
                    std::string d;
                    put32(d, 0);
                    put32(d, ro ? access_read : access_all);
                    a.contexts.emplace_back("MxAc", d);
                }
                else if (c.name == "QFid")
                {
                    std::string d;
                    put64(d, o.n.file_id);
                    d.append(24, '\0');
                    a.contexts.emplace_back("QFid", d);
                }
                else if (c.name == "AAPL")
                {
                    if (std::string d = aapl_reply(c.data, share, q); !d.empty())
                        a.contexts.emplace_back("AAPL", std::move(d));
                }
            }
            // The related requests of its compound name it, the ones that waited for it as well.
            w->last_id = o.id;
            const uint64_t vid = o.id.volatile_id;
            // A file made is committed at once, empty, so a stat by its name finds it; one overwritten is emptied for
            // every open of it (its staging) but keeps its old version until its close, so a versioned bucket gets
            // one version a save and S3 never reads it empty.
            const bool made_now = o.fresh && action == action_created;
            const bool emptied_now = o.fresh && !made_now && !dir;
            route_breaks(o);
            // Extended attributes the CREATE gave (an ExtA context), set once the file is there.
            auto eas = std::make_shared<std::vector<std::pair<std::string, std::string>>>();
            for (const create_context& c : q.contexts)
                if (c.name == "ExtA" && !dir && !parse_full_ea_list(c.data, *eas))
                    eas->clear();
            const auto set_eas = [this, eas, share, who, key]()
            {
                for (auto& [name, value] : *eas)
                    m_store.set_xattr(who, share, key, name, value, [](fs::fs_err) {});
            };
            // The attributes asked are the file's before the client hears of it: a CLOSE right after commits the
            // staging, which has them then (take_fs), instead of racing them.
            const auto with_attrs = [this, alive, share, who, key, asked_attrs](std::function<void()> then)
            {
                if (!asked_attrs)
                {
                    then();
                    return;
                }
                m_store.set_basics(who, share, key, {}, true, asked_attrs, [alive, then](fs::fs_err)
                {
                    if (*alive)
                        then();
                });
            };
            keep_open(std::move(o));
            if (emptied_now)
            {
                // A file overwritten or superseded keeps no named stream (MS-FSA 2.1.5.1.2.1, smbtorture
                // smb2.streams.create-disposition): they go before the client hears of it.
                const auto drop_streams = [this, alive, share, who, key](std::function<void()> then)
                {
                    m_store.stream_names(who, share, key, [this, alive, share, who, key, then](
                                                              fs::fs_err, std::vector<std::string> names)
                    {
                        if (!*alive)
                            return;
                        auto left = std::make_shared<size_t>(names.size());
                        if (!*left)
                        {
                            then();
                            return;
                        }
                        for (const std::string& name : names)
                            m_store.write_stream(who, share, key, name, {}, true, [alive, left, then](fs::fs_err)
                            {
                                if (*alive && --*left == 0)
                                    then();
                            });
                    });
                };
                staged(vid, [this, alive, vid, a, answer, set_eas, with_attrs, drop_streams](uint32_t st)
                {
                    if (!*alive)
                        return;
                    if (st != status::success)
                    {
                        drop_open(vid);
                        answer(st, {});
                        return;
                    }
                    drop_streams([a, answer, set_eas, with_attrs]()
                    {
                        with_attrs([a, answer, set_eas]()
                        {
                            answer(status::success, build_create(a));
                            set_eas();
                        });
                    });
                });
                return;
            }
            if (!made_now)
            {
                answer(status::success, build_create(a));
                set_eas();
                return;
            }
            // A file made is so at once, as on Windows: a stat by its name before the close finds it. Its times are
            // the ones that commit gave it, which a listing then gives too (smbtorture smb2.dir.find compares them),
            // not the clock read before it.
            commit(vid, [this, alive, vid, a, answer, set_eas, with_attrs, who, share, key](uint32_t st)
            {
                if (!*alive)
                    return;
                if (st != status::success)
                {
                    drop_open(vid);
                    answer(st, {});
                    return;
                }
                m_store.stat(who, share, key, [this, alive, vid, a, answer, set_eas, with_attrs](fs::node made) mutable
                {
                    if (!*alive)
                        return;
                    if (made.err == fs::fs_err::ok && !made.directory)
                    {
                        const file_basics b = basics_of(made);
                        a.basics.creation = b.creation;
                        a.basics.last_access = b.last_access;
                        a.basics.last_write = b.last_write;
                        a.basics.change = b.change;
                        if (open* p = open_of(vid))
                        {
                            p->n.mtime_ms = made.mtime_ms;
                            p->n.mtime_sub_ns = made.mtime_sub_ns;
                            p->n.version_ms = made.version_ms;
                        }
                    }
                    with_attrs([a, answer, set_eas]()
                    {
                        answer(status::success, build_create(a));
                        set_eas();
                    });
                });
            }, true);
            });
            };
            (*attempt)(0);
        };
        if (!fresh || !want_dir)
        {
            if (!exists)
            {
                fs::node made;
                made.err = fs::fs_err::ok;
                made.mtime_ms = static_cast<int64_t>(fs::ms_of_filetime(m_now()));
                opened(made, true, false);
            }
            else
                opened(n, fresh, n.directory);
            return;
        }
        // A new folder is its marker, made before the answer; made under the client's directory lease of the folder
        // it is in (a v2 lease's ParentLeaseKey), that lease sees it unbroken.
        fs::who maker = who;
        for (const create_context& cc : q.contexts)
            if (lease_ctx l; cc.name == "RqLs" && parse_lease_ctx(cc.data, l) && l.v2 && (l.flags & lease_flag_parent_key))
            {
                maker.parent_lease.assign(reinterpret_cast<const char*>(m_offer.client_guid.data()), 16);
                maker.parent_lease.append(reinterpret_cast<const char*>(l.parent.data()), 16);
            }
        m_store.make_folder(maker, share, key + "/", [this, alive, opened, r](fs::fs_err e)
        {
            if (!*alive)
                return;
            if (e != fs::fs_err::ok)
            {
                r(status_of(e), {});
                return;
            }
            fs::node made;
            made.err = fs::fs_err::ok;
            made.directory = true;
            made.mtime_ms = static_cast<int64_t>(fs::ms_of_filetime(m_now()));
            opened(made, true, true);
        });
    };
    m_store.stat(who, share, key, [this, alive, share, who, key, decide, posix](fs::node n) mutable
    {
        if (!*alive)
            return;
        if (n.err != fs::fs_err::not_found || share->case_sensitive || posix || key == share->prefix)
        {
            decide(key, std::move(n));
            return;
        }
        // Not there as written: Windows and macOS clients take a name in any case (share_P76 6, "Groß/Klein").
        m_store.resolve(who, share, key, [this, alive, share, who, key, decide, n](std::string found) mutable
        {
            if (!*alive)
                return;
            if (found == key)
            {
                decide(key, std::move(n));
                return;
            }
            m_store.stat(who, share, found, [alive, found, decide](fs::node n2) mutable
            {
                if (*alive)
                    decide(found, std::move(n2));
            });
        });
    });
}

void connection::open_pipe(const std::shared_ptr<work>& w, uint64_t sid, uint32_t tid, const create_req& q, reply r)
{
    std::string_view name = q.name;
    while (!name.empty() && name.front() == '\\')
        name.remove_prefix(1);
    if (name.size() > 5 && same_name(name.substr(0, 5), "PIPE\\"))
        name.remove_prefix(5);
    // \srvsvc lists the shares, \lsarpc names the SIDs of a descriptor, \wkssvc says what the server is.
    rpc::iface which{};
    if (!rpc::iface_of(name, which))
    {
        r(status::object_name_not_found, {});
        return;
    }
    const session& s = m_sessions.at(sid);
    open o;
    o.id = {persistent_id(), m_next_open};
    ++m_next_open;
    o.session = sid;
    o.tree = tid;
    o.key = std::string(name);
    o.writable = true;
    o.n.err = fs::fs_err::ok;
    o.n.mtime_ms = static_cast<int64_t>(fs::ms_of_filetime(m_now()));
    o.pipe = std::make_shared<rpc::pipe>();
    o.pipe->which = which;
    o.pipe->server_name = m_cfg.netbios_name;
    o.pipe->domain = m_cfg.netbios_domain;
    o.pipe->names = m_sid_names;
    for (const fs::share& sh : m_store.shares(s.who))
        if ((!s.guest || sh.guest_ok) && sh.browseable)
            o.pipe->shares.push_back({sh.name, rpc::stype_disk, sh.comment});
    o.pipe->shares.push_back({"IPC$", rpc::stype_ipc_special, "IPC Service"});
    create_resp a;
    a.action = action_opened;
    a.basics = basics_of(o.n);
    a.id = o.id;
    w->last_id = o.id;
    keep_open(std::move(o));
    r(status::success, build_create(a));
}

void connection::staged(uint64_t vid, std::function<void(uint32_t)> then)
{
    open* o = open_of(vid);
    if (!o)
    {
        then(status::file_closed);
        return;
    }
    if (o->staging)
    {
        then(status::success);
        return;
    }
    const fs::share* sh = share_of(*o);
    if (!sh)
    {
        then(status::file_closed);
        return;
    }
    auto alive = m_alive;
    m_store.stage(who_of(*o), *sh, o->key, !o->fresh, [this, alive, vid, then = std::move(then)](fs::fs_err e,
                                                                                               std::shared_ptr<fs::staging> st)
    {
        if (!*alive)
            return;
        open* p = open_of(vid);
        if (!p)
        {
            then(status::file_closed);
            return;
        }
        if (e != fs::fs_err::ok || !st)
        {
            then(status_of(e == fs::fs_err::ok ? fs::fs_err::io : e));
            return;
        }
        p->staging = std::move(st);
        then(status::success);
    });
}

void connection::commit(uint64_t vid, std::function<void(uint32_t)> then, bool visible)
{
    open* o = open_of(vid);
    if (!o || o->directory || !o->dirty)
    {
        then(status::success);
        return;
    }
    // A named stream is written whole, to the stream area of its file.
    if (!o->stream.empty())
    {
        const fs::share* sh = share_of(*o);
        if (!sh)
        {
            then(status::file_closed);
            return;
        }
        o->dirty = false;
        auto alive = m_alive;
        m_store.write_stream(who_of(*o), *sh, o->key, o->stream, o->stream_bytes, false,
                             [this, alive, vid, then](fs::fs_err e)
        {
            if (!*alive)
                return;
            if (e != fs::fs_err::ok)
                if (open* p = open_of(vid))
                    p->dirty = true;
            then(e == fs::fs_err::ok ? status::success : e == fs::fs_err::too_large ? status::disk_full : status_of(e));
        });
        return;
    }
    // One commit of a file at a time; what asks meanwhile is answered by the next, which finds what it must.
    if (o->committing)
    {
        o->after_commit.push_back(std::move(then));
        return;
    }
    o->committing = true;
    const uint64_t writes = o->writes;
    const auto finished = [this, vid](uint32_t st, const std::function<void(uint32_t)>& done)
    {
        open* q = open_of(vid);
        std::vector<std::function<void(uint32_t)>> waiting;
        if (q)
        {
            q->committing = false;
            waiting.swap(q->after_commit);
        }
        done(st);
        for (auto& w : waiting)
            commit(vid, std::move(w));
    };
    // A file made and never written is committed empty; `then` moves along, a copy of it copies what it wraps.
    staged(vid, [this, vid, then = std::move(then), writes, finished, visible](uint32_t st) mutable
    {
        open* p = open_of(vid);
        if (st != status::success || !p)
        {
            finished(st, then);
            return;
        }
        auto alive = m_alive;
        auto committed = [this, alive, vid, then = std::move(then), writes, finished, visible](fs::fs_err e)
        {
            if (!*alive)
                return;
            if (open* q = open_of(vid); q && e == fs::fs_err::ok)
            {
                // Writes that came while it was committed are the next commit's, and a commit that only made the
                // file visible leaves its close one that syncs it.
                q->dirty = q->writes != writes || visible;
                q->visible_writes = visible && q->writes == writes ? writes : ~uint64_t{0};
                q->fresh = false;
                q->n.size = q->staging->size();
                q->n.err = fs::fs_err::ok;
            }
            finished(status_of(e), then);
        };
        if (visible)
            p->staging->commit_visible(std::move(committed));
        else
            p->staging->commit(std::move(committed));
    });
}

void connection::tick()
{
    // A file written and then left quiet for a second is the store's, though the client keep it open: Linux closes
    // a second late and Windows keeps a file open as long as the program does. Not while a write of it is unanswered:
    // writes the kernel throttles under a load of dirty pages wait for seconds, and a file committed in the middle of
    // them has every later write staged over the new object and copied or applied into it again at the next commit
    // (share_P76 W2: a 10 GiB write's commit 5-27 s instead of a tenth of one).
    const uint64_t now = m_now() / 10000;
    std::vector<uint64_t> due;
    for (const auto& [vid, o] : m_opens)
    {
        if (!o.dirty || o.committing || !o.staging || o.writes_out != 0)
            continue;
        // The share's `commit_after` (a second without it).
        const fs::share* sh = share_of(o);
        const uint64_t quiet = sh ? static_cast<uint64_t>(sh->commit_after_ms) : 1000;
        if (now >= o.last_write_ms + quiet)
            due.push_back(vid);
    }
    for (const uint64_t vid : due)
        commit(vid, [](uint32_t) {});
    // A sign-in not finished in its time is given up, and a connection that has not negotiated in it is ended.
    // A sign-in not finished in its time is dropped; a re-authentication's gives back the session it was of.
    for (auto it = m_sessions.begin(); it != m_sessions.end();)
    {
        if (it->second.valid || now < it->second.began_ms + signin_ms)
        {
            ++it;
            continue;
        }
        const uint64_t sid = it->first;
        it = m_sessions.erase(it);
        if (const auto saved = m_reauth_saved.find(sid); saved != m_reauth_saved.end())
        {
            m_sessions.emplace(sid, std::move(saved->second));
            m_reauth_saved.erase(saved);
            it = m_sessions.begin();
        }
    }
    if (!m_negotiated && now >= m_born_ms + signin_ms)
    {
        deliver({});
        return;
    }
    // Nor does one live on without a session: it held a place of the listener's, and what it may send, for hours.
    if (!m_reauth_saved.empty() ||
        std::any_of(m_sessions.begin(), m_sessions.end(), [](const auto& s) { return s.second.valid; }))
        m_session_seen_ms = now;
    else if (now >= std::max(m_session_seen_ms, m_born_ms) + sessionless_ms)
    {
        deliver({});
        return;
    }
    // A session holds while its user is one of the storage's, and an idp's drive password's while its account and
    // device do: a removed user's and a revoked device's end within this tick, the next request answered
    // USER_SESSION_DELETED.
    std::vector<uint64_t> gone;
    for (const auto& [id, se] : m_sessions)
        if (se.valid && !se.who.guest && !m_store.still_signed_in(se.who))
            gone.push_back(id);
    const holding_after hold(*this);
    for (const uint64_t sid : gone)
    {
        // What it waits on is answered as a deleted session's, and its files are let go as a LOGOFF lets them.
        end_waiting(hold, [sid](const waiting& p) { return p.req.session_id == sid; }, status::user_session_deleted);
        std::erase_if(m_opens, [this, sid](auto& p)
        {
            if (p.second.session != sid)
                return false;
            let_go(p.second);
            unindex_lease(p.second);
            return true;
        });
        m_sessions.erase(sid);
    }
    // A wake that was lost (a shard that went while it told a change) costs a waiting lock a second, not forever.
    retry_locks();
}

uint32_t connection::cached_of_oplock(uint8_t level)
{
    switch (level)
    {
        case oplock_batch:     return fs::cache_read | fs::cache_handle | fs::cache_write;
        case oplock_exclusive: return fs::cache_read | fs::cache_write;
        case oplock_level2:    return fs::cache_read;
        default:               return 0;
    }
}

uint8_t connection::oplock_of_cached(uint32_t cached)
{
    if (!(cached & fs::cache_read))
        return oplock_none;
    if (cached & fs::cache_write)
        return cached & fs::cache_handle ? oplock_batch : oplock_exclusive;
    return oplock_level2;
}

void connection::send_break(uint64_t vid, const fs::lease_break& b)
{
    // Not a break: another client's open of its application instance took its place (handle_table::admit).
    if (b.forced)
    {
        close_by_server(vid);
        return;
    }
    if (m_cfg.counters)
        ++m_cfg.counters->breaks[static_cast<uint8_t>(b.cause) % fs::break_causes]
                                [static_cast<uint8_t>(b.proto) % fs::break_protos];
    open* o = open_of(vid);
    if (m_ended || !o || (!o->leased && !o->oplock))
        return;
    if (b.ack)
    {
        o->breaking = true;
        o->breaking_to = b.to;
        ++o->break_seq;
    }
    else
        o->cached = b.to;
    if (o->leased)
    {
        lease_break_state& lb = m_lease_breaks[o->lease.key];
        lb.breaking = b.ack;
        lb.to = b.to;
        ++lb.seq;
    }
    // Every open of the connection that holds the lease caches what it does now.
    if (o->leased && !b.ack)
        for (auto& [v, x] : m_opens)
            if (x.leased && x.lease.key == o->lease.key)
                x.cached = b.to;
    // Unsigned, MessageId all ones and TreeId 0; an oplock's names its open's session, a lease's none (MS-SMB2 3.3.4.6,
    // 3.3.4.7).
    header h;
    h.command    = static_cast<uint16_t>(cmd::oplock_break);
    h.flags      = flag_response;
    h.message_id = ~uint64_t{0};
    if (o->oplock)
        h.session_id = o->session;
    std::string msg;
    write_header(msg, h);
    msg += o->oplock ? build_oplock_break(oplock_of_cached(b.to), o->id)
                     : build_lease_break(o->lease.key, o->lease_v2 ? b.epoch : 0, b.ack ? lease_break_ack_required : 0,
                                         b.from, b.to);
    // The lease's epoch as its client knows it now, which a durable reconnect answers (smbtorture
    // smb2.durable-v2-open.*-lease).
    if (!o->oplock)
        for (auto& [v, x] : m_opens)
            if (x.leased && x.lease.key == o->lease.key)
                x.lease.epoch = b.epoch;
    // A session that seals has everything to its client sealed (MS-SMB2 3.3.4.1.4). A lease's break goes out on the
    // client's oldest connection, which acknowledges it for this one (lease_elsewhere), sealed too (smbtorture
    // smb2.lease.v2_complex1 with encryption): under a session there that seals, the same user's first; with none
    // there it stays here, under the open's session's key.
    const auto s = m_sessions.find(o->session);
    const bool sealed = s != m_sessions.end() && s->second.valid && (s->second.encrypt || s->second.client_seals);
    connection* on = o->leased ? lease_channel() : this;
    uint64_t seal_sid = 0;
    if (sealed && on != this)
    {
        for (const bool same_user : {true, false})
        {
            for (const auto& [sid, x] : on->m_sessions)
                if (x.valid && (x.encrypt || x.client_seals) && (!same_user || x.who.user == s->second.who.user))
                {
                    seal_sid = sid;
                    break;
                }
            if (seal_sid)
                break;
        }
        if (!seal_sid)
            on = this;
    }
    if (sealed && on == this)
        msg = seal_out(o->session, s->second.keys.encrypt, s->second.nonce, msg);
    else if (sealed)
    {
        auto& t = on->m_sessions.at(seal_sid);
        msg = on->seal_out(seal_sid, t.keys.encrypt, t.nonce, msg);
    }
    std::string out;
    write_frame_length(out, msg.size());
    out += msg;
    on->push_any(std::move(out));
}

connection* connection::lease_channel()
{
    connection* best = this;
    if (!m_cfg.sessions)
        return best;
    for (const auto& [id, c] : m_cfg.sessions->by_id)
        if (c && c != best && !c->m_ended && c->m_order && c->m_order < best->m_order &&
            c->m_offer.client_guid == m_offer.client_guid)
            best = c;
    return best;
}

std::pair<connection*, uint64_t> connection::lease_elsewhere(const std::array<uint8_t, 16>& key, uint64_t sid) const
{
    const auto me = m_sessions.find(sid);
    if (!m_cfg.sessions || me == m_sessions.end() || !me->second.valid || me->second.guest)
        return {nullptr, 0};
    for (const auto& [id, c] : m_cfg.sessions->by_id)
    {
        if (c == this || c->m_offer.client_guid != m_offer.client_guid)
            continue;
        for (const auto& [vid, x] : c->m_opens)
        {
            if (!x.leased || x.lease.key != key || !x.handle)
                continue;
            const auto s = c->m_sessions.find(x.session);
            if (s != c->m_sessions.end() && s->second.valid && !s->second.guest && s->second.who.user == me->second.who.user)
                return {c, x.session};
        }
    }
    return {nullptr, 0};
}

void connection::do_break_ack(const std::shared_ptr<work>& w, uint64_t sid, uint32_t, std::string_view msg, reply r)
{
    break_ack q;
    if (!parse_break_ack(msg, q))
    {
        r(status::invalid_parameter, {});
        return;
    }
    open* o = nullptr;
    if (q.lease)
    {
        // Any open of the lease carries its acknowledgment to the table, which knows the lease by its key.
        for (auto& [vid, x] : m_opens)
            if (x.leased && x.lease.key == q.key && x.session == sid && x.handle)
                o = &x;
        if (!o)
        {
            // A lease is its client's, not a connection's (MS-SMB2 3.3.1.4): acknowledged on another connection of
            // the client by the same user, it is taken where the lease's open is (smbtorture smb2.lease.v2_complex2).
            if (const auto [peer, psid] = lease_elsewhere(q.key, sid); peer)
            {
                peer->do_break_ack(w, psid, 0, msg, std::move(r));
                return;
            }
            r(status::object_name_not_found, {});
            return;
        }
    }
    else
    {
        const file_id want = q.id == related_id ? w->last_id : q.id;
        o = open_of(want.volatile_id);
        if (!o || o->id.persistent != want.persistent || o->session != sid || !o->oplock)
        {
            r(status::file_closed, {});
            return;
        }
    }
    // A lease's acknowledgment (MS-SMB2 3.3.5.22.2): of a lease being broken, to a subset of what it breaks to.
    // An oplock's (MS-SMB2 3.3.5.22.1): of an oplock being broken, to a level its old one may go to; one that may
    // not ends the oplock as none and is refused.
    const auto lb = q.lease ? m_lease_breaks.find(q.key) : m_lease_breaks.end();
    const bool breaking = q.lease ? lb != m_lease_breaks.end() && lb->second.breaking : o->breaking;
    // An oplock already none (a level II broken to none asks no acknowledgment) is INVALID_OPLOCK_PROTOCOL, as Windows
    // answers it (smbtorture smb2.oplock.levelii500); one held and not being broken INVALID_DEVICE_STATE.
    if (!o->handle || !breaking)
    {
        r(q.lease                                         ? status::unsuccessful
          : oplock_of_cached(o->cached) == oplock_none    ? status::invalid_oplock_protocol
                                                          : status::invalid_device_state, {});
        return;
    }
    uint32_t state = q.state;
    uint32_t refused = status::success;
    if (q.lease)
    {
        if (state & ~lb->second.to)
        {
            r(status::request_not_accepted, {});
            return;
        }
    }
    else
    {
        const uint8_t was = oplock_of_cached(o->cached);
        const bool may = was == oplock_exclusive ? q.level == oplock_level2 || q.level == oplock_none
                       : was == oplock_batch     ? q.level == oplock_level2 || q.level == oplock_none ||
                                                   q.level == oplock_exclusive
                       : was == oplock_level2    ? q.level == oplock_none
                                                 : false;
        if (q.level == oplock_lease)
            refused = status::invalid_parameter;
        else if (!may)
            refused = status::invalid_oplock_protocol;
        // Level II is held after it; none and exclusive leave none.
        state = refused == status::success && q.level == oplock_level2 ? fs::cache_read : 0;
        if (state & ~o->breaking_to)
            state = 0;
    }
    const uint64_t vid = o->id.volatile_id;
    const uint32_t seq = q.lease ? lb->second.seq : o->break_seq;
    auto alive = m_alive;
    o->handle->ack(state, [this, alive, vid, q, state, refused, seq, r](fs::fs_err e)
    {
        if (!*alive)
            return;
        if (e != fs::fs_err::ok)
        {
            r(q.lease ? status::unsuccessful : status::invalid_device_state, {});
            return;
        }
        if (open* x = open_of(vid))
        {
            for (auto& [v, y] : m_opens)
                if (&y == x || (x->leased && y.leased && y.lease.key == x->lease.key))
                    y.cached = state;
            // A break told meanwhile (a rename that waited for this one) is still to be acknowledged.
            if (!q.lease && x->break_seq == seq)
                x->breaking = false;
        }
        if (q.lease)
            if (const auto l = m_lease_breaks.find(q.key); l != m_lease_breaks.end() && l->second.seq == seq)
                l->second.breaking = false;
        if (refused != status::success)
        {
            r(refused, {});
            return;
        }
        break_ack a = q;
        a.state = state;
        a.level = oplock_of_cached(state);
        r(status::success, build_break_ack(a));
    });
}

void connection::do_lock(const std::shared_ptr<work>& w, const header& h, uint64_t vid, std::string_view msg, reply r)
{
    lock_req q;
    open* o = open_of(vid);
    if (!parse_lock(msg, q) || !o)
    {
        r(status::invalid_parameter, {});
        return;
    }
    if (o->pipe || o->directory || !o->handle)
    {
        r(status::invalid_device_request, {});
        return;
    }
    if (q.locks.size() > max_lock_elements)
    {
        r(status::insufficient_resources, {});
        return;
    }
    // Every element unlocks when the first does, or locks in one of the four ways there are, failing at once when
    // there are several (MS-SMB2 3.3.5.14); the unlocks before one that is refused stand, as smbtorture's
    // multiple-unlock has Windows do.
    const bool unlock = q.locks.front().flags & lock_unlock;
    std::vector<fs::range_req> ranges;
    uint32_t refused = status::success;
    for (const lock_element& e : q.locks)
    {
        const uint32_t kind = e.flags & ~lock_fail_immediately;
        if (unlock ? e.flags != lock_unlock
                   : (kind != lock_shared && kind != lock_exclusive) ||
                         (q.locks.size() > 1 && !(e.flags & lock_fail_immediately)))
        {
            refused = status::invalid_parameter;
            break;
        }
        if (e.length != 0 && e.offset + (e.length - 1) < e.offset)
        {
            refused = status::invalid_lock_range;
            break;
        }
        ranges.push_back({e.offset, e.length, kind == lock_exclusive});
    }
    if (refused != status::success && (!unlock || ranges.empty()))
    {
        r(refused, {});
        return;
    }
    // Lock replay (MS-SMB2 3.3.5.14): of a resilient handle on 2.1, or on SMB 3 a durable, resilient or persistent one
    // or any of a connection that does multichannel (smbtorture smb2.lock.replay_smb3_specification_multi),
    // a LOCK whose bucket (1..64) holds its number already is one the client sent again after losing the answer --
    // a success, nothing done twice; another empties the bucket first and fills it once granted.
    uint32_t bucket = 0;
    const uint8_t number = static_cast<uint8_t>(q.sequence & 0xF);
    if ((m_dialect == dialect_210 && o->resilient) ||
        (m_dialect >= dialect_300 &&
         (o->durable || o->resilient || o->persistent || (m_capabilities & cap_multi_channel))))
        if (const uint32_t b = (q.sequence >> 4) & 0x0FFFFFFF; b >= 1 && b <= 64)
        {
            if (o->lock_seq[b - 1] == number + 1)
            {
                r(status::success, build_empty());
                return;
            }
            o->lock_seq[b - 1] = 0;
            bucket = b;
        }
    const bool wait = !unlock && !(q.locks.front().flags & lock_fail_immediately);
    auto alive = m_alive;
    o->handle->lock(ranges, unlock, [this, alive, w, h, vid, ranges, wait, unlock, refused, bucket, number, r](fs::fs_err e)
    {
        if (!*alive)
            return;
        if (e == fs::fs_err::ok)
        {
            // A lock taken ends what other clients cache of the file's bytes (MS-FSA 2.1.5.8, LOCK_CONTROL); a
            // persistent open's line keeps what it holds now.
            if (open* p = open_of(vid); p && p->handle)
            {
                if (!unlock)
                    p->handle->written();
                track_locks(*p, ranges, unlock);
                if (bucket && refused == status::success)
                    p->lock_seq[bucket - 1] = static_cast<uint8_t>(number + 1);
            }
            r(refused, refused == status::success ? build_empty() : std::string{});
            return;
        }
        if (e != fs::fs_err::lock_conflict)
        {
            r(status_of(e), {});
            return;
        }
        if (!wait || !open_of(vid))
        {
            r(status::lock_not_granted, {});
            return;
        }
        // It waits, answered STATUS_PENDING now and for good once the ranges are free, or a CANCEL, its CLOSE, its
        // tree's or session's end ends it.
        const uint64_t aid = m_next_async++;
        waiting p;
        p.req = h;
        p.sealed = w->sealed;
        p.channel = w->channel;
        p.vid = vid;
        p.ranges = ranges;
        p.lock_bucket = bucket;
        p.lock_number = number;
        m_pending.emplace(aid, std::move(p));
        w->async_id = aid;
        w->went_async.push_back(aid);
        r(status::pending, {});
    });
}

// ─── CHANGE_NOTIFY ──────────────────────────────────────────────────────────

void connection::do_change_notify(const std::shared_ptr<work>& w, const header& h, uint64_t vid, std::string_view msg,
                                  reply r)
{
    change_notify_req q;
    open* o = open_of(vid);
    if (!parse_change_notify(msg, q) || !o)
    {
        r(status::invalid_parameter, {});
        return;
    }
    // A folder is watched, never a file (MS-SMB2 3.3.5.19), with no more asked for than a frame carries.
    if (!o->directory || q.output_length > max_io)
    {
        r(status::invalid_parameter, {});
        return;
    }
    // By an open that may list it (MS-SMB2 3.3.5.19: FILE_LIST_DIRECTORY).
    if (!(o->access & (access_list_directory | access_generic_read | access_generic_all | access_maximum)))
    {
        r(status::access_denied, {});
        return;
    }
    // A CHANGE_NOTIFY that would wait with related requests behind it in its compound is INTERNAL_ERROR, as Windows
    // answers it (MS-SMB2 <159>, <162>; smbtorture smb2.compound.interim2): only a compound's last request waits on
    // a folder, the ones behind it never waiting for a change that may not come.
    if (w->at + 1 < w->parts.size() && !(o->watch_ready && (!o->notify_events.empty() || o->notify_over)))
    {
        r(status::internal_error, {});
        return;
    }
    // What a folder's open hears of, and how deep, is what its first request asked: filter and WATCH_TREE stay until
    // the open closes, whatever a later request says (MS-SMB2 3.3.5.19 with MS-FSA 2.1.5.11: the open's notify state
    // is made once; smbtorture smb2.notify.rec asks a tree first and one level after, and hears the tree's nine).
    if (!o->watch_asked)
    {
        o->watch_filter = q.filter;
        o->watch_tree = (q.flags & notify_watch_tree) != 0;
    }
    // What came since the last answer is this one's at once.
    if (o->watch_ready && (!o->notify_events.empty() || o->notify_over))
    {
        auto [st, body] = notify_take(*o, q.output_length);
        r(st, std::move(body));
        return;
    }
    // It waits from now, so a CANCEL that comes before its interim answer finds it; that answer goes once the watch
    // is had, so no change made after it is missed.
    const uint64_t aid = m_next_async++;
    waiting pw;
    pw.req = h;
    pw.sealed = w->sealed;
    pw.channel = w->channel;
    pw.vid = vid;
    pw.notify = true;
    m_pending.emplace(aid, std::move(pw));
    o->notify_queue.emplace_back(aid, q.output_length);
    auto alive = m_alive;
    const auto pending = [this, alive, w, aid, r]()
    {
        if (!*alive)
            return;
        w->async_id = aid;
        w->went_async.push_back(aid);
        r(status::pending, {});
    };
    if (o->watch_asked)
    {
        if (o->watch_ready)
            pending();
        else
            m_watch_ready_then[vid].push_back(pending);
        return;
    }
    const fs::share* sh = share_of(*o);
    if (!sh)
    {
        m_pending.erase(aid);
        o->notify_queue.pop_back();
        r(status::file_closed, {});
        return;
    }
    o->watch_asked = true;
    o->notify_cap  = q.output_length;
    std::string folder = o->key;
    if (!folder.empty() && folder.back() != '/')
        folder += '/';
    m_watch_ready_then[vid].push_back(pending);
    auto ready = std::make_shared<bool>(false);
    // The store is asked for all below the folder, so a later request may watch the tree.
    const uint64_t id = m_store.watch(who_of(*o), *sh, std::move(folder), true,
        [this, alive, vid](const fs::key_change& c)
        {
            if (*alive)
                notified(vid, c);
        },
        [this, alive, ready, vid]()
        {
            *ready = true;
            if (!*alive)
                return;
            if (open* p = open_of(vid))
                p->watch_ready = true;
            auto then = std::move(m_watch_ready_then[vid]);
            m_watch_ready_then.erase(vid);
            for (auto& t : then)
                t();
        });
    open* p = open_of(vid);
    if (id == 0 && !*ready)
    {
        m_watch_ready_then.erase(vid);
        if (p)
        {
            p->watch_asked = false;
            p->notify_queue.clear();
        }
        m_pending.erase(aid);
        r(status::access_denied, {});
        return;
    }
    if (p && id)
    {
        fs::backing* store = &m_store;
        p->watch = std::shared_ptr<void>(nullptr, [store, id](void*) { store->unwatch(id); });
    }
}

void connection::notified(uint64_t vid, const fs::key_change& c)
{
    open* o = open_of(vid);
    if (!o)
        return;
    std::string folder = o->key;
    if (!folder.empty() && folder.back() != '/')
        folder += '/';
    // The folder watched is gone: what waits on it ends with DELETE_PENDING, as on Windows (smbtorture
    // smb2.notify.rmdir), rather than waiting for a change that cannot come.
    if (c.action == fs::change_action::removed && c.key == folder)
    {
        const holding_after hold(*this);
        end_waiting(hold, [vid](const waiting& p) { return p.notify && p.vid == vid; }, status::delete_pending);
        return;
    }
    // A name as the watch sees it: below its folder, a child of it unless it watches the tree; empty when not seen.
    const auto seen = [&](const std::string& key, bool& dir) -> std::string
    {
        if (key.size() <= folder.size() || !key.starts_with(folder))
            return {};
        std::string rest = key.substr(folder.size());
        dir = rest.ends_with('/');
        if (dir)
            rest.pop_back();
        if (rest.empty() || (!o->watch_tree && rest.find('/') != std::string::npos))
            return {};
        // Each name as a listing gives it, and none a listing leaves out.
        std::string out;
        for (size_t at = 0; at <= rest.size();)
        {
            const size_t end = std::min(rest.find('/', at), rest.size());
            const std::string name = fs::windows_name(std::string_view(rest).substr(at, end - at));
            if (name.empty())
                return {};
            out += name;
            if (end < rest.size())
                out += '/';
            at = end + 1;
        }
        return out;
    };
    bool dir = false, old_dir = false;
    const std::string name = seen(c.key, dir);
    const std::string old = c.action == fs::change_action::renamed ? seen(c.old_key, old_dir) : std::string{};
    const uint32_t names = dir || old_dir ? notify_dir_name : notify_file_name;
    std::vector<std::pair<uint32_t, std::string>> got;
    switch (c.action)
    {
        case fs::change_action::added:
            if (!name.empty() && (o->watch_filter & names))
                got.emplace_back(action_added, name);
            break;
        case fs::change_action::removed:
            if (!name.empty() && (o->watch_filter & names))
                got.emplace_back(action_removed, name);
            break;
        case fs::change_action::modified:
            if (!name.empty() && !dir && (o->watch_filter & (notify_size | notify_last_write)))
                got.emplace_back(action_modified, name);
            break;
        // Its times or attributes: a watch of those, or of the last write a client may have set (smbtorture
        // smb2.notify.mask-change).
        case fs::change_action::attributes:
            if (!name.empty() && (o->watch_filter & (notify_attributes | notify_last_write | notify_creation)))
                got.emplace_back(action_modified, name);
            break;
        case fs::change_action::touched:
            if (!name.empty() && (o->watch_filter & notify_attributes))
                got.emplace_back(action_modified, name);
            break;
        case fs::change_action::renamed:
            // Into or out of what the watch sees is an arrival or a departure.
            if (!(o->watch_filter & names))
                break;
            if (!old.empty() && !name.empty())
            {
                // Within one folder the old name and the new; between two a removal there and an arrival here, as
                // Windows tells a tree's watch (smbtorture smb2.notify.rec).
                const auto parent = [](const std::string& n)
                {
                    const size_t slash = n.rfind('/');
                    return slash == std::string::npos ? std::string{} : n.substr(0, slash);
                };
                const bool moved = parent(old) != parent(name);
                got.emplace_back(moved ? action_removed : action_renamed_old, old);
                got.emplace_back(moved ? action_added : action_renamed_new, name);
            }
            else if (!name.empty())
                got.emplace_back(action_added, name);
            else if (!old.empty())
                got.emplace_back(action_removed, old);
            break;
    }
    if (got.empty())
        return;
    if (!o->notify_over)
    {
        for (auto& g : got)
        {
            o->notify_bytes = notify_info_size(o->notify_bytes, g.second);
            o->notify_events.push_back(std::move(g));
        }
        // More than the first request's buffer holds is a folder to list again (STATUS_NOTIFY_ENUM_DIR), the changes
        // given up, as is more than a bound of them.
        if (o->notify_events.size() > 4096 || o->notify_bytes > o->notify_cap)
        {
            o->notify_events.clear();
            o->notify_bytes = 0;
            o->notify_over = true;
        }
    }
    // The oldest request still waiting takes them; a cancelled one is gone from m_pending.
    while (!o->notify_queue.empty())
    {
        const auto [aid, room] = o->notify_queue.front();
        o->notify_queue.pop_front();
        if (!m_pending.contains(aid))
            continue;
        auto [st, body] = notify_take(*o, room);
        complete(aid, st, std::move(body));
        break;
    }
}

std::pair<uint32_t, std::string> connection::notify_take(open& o, uint32_t room)
{
    if (o.notify_over)
    {
        o.notify_over = false;
        return {status::notify_enum_dir, build_buffer_resp({})};
    }
    // Changes that do not fit the answer are given up for a listing again, as Windows does.
    std::string info = build_notify_info(o.notify_events);
    o.notify_events.clear();
    o.notify_bytes = 0;
    if (info.size() > room)
        return {status::notify_enum_dir, build_buffer_resp({})};
    return {status::success, build_buffer_resp(info)};
}

void connection::do_close(uint64_t vid, std::string_view msg, reply r)
{
    close_req q;
    if (!parse_close(msg, q))
    {
        r(status::invalid_parameter, {});
        return;
    }
    auto alive = m_alive;
    // The last write time as its staging has it before the commit lets it go (another handle's set time among it).
    bool visible_close = false;
    if (open* o = open_of(vid))
    {
        took_write_time(*o);
        // A file made and never written, and one deleted on its close: durable at the client's FLUSH, as SMB has it,
        // their syncs one group's.
        if (m_store.names_until_flush())
        {
            visible_close = o->dirty && o->visible_writes == o->writes && o->stream.empty();
            if (visible_close || o->delete_on_close)
                m_names_unsynced = true;
        }
    }
    commit(vid, [this, alive, vid, q, r = std::move(r)](uint32_t st) mutable
    {
        if (!*alive)
            return;
        open* o = open_of(vid);
        if (!o)
        {
            r(status::file_closed, {});
            return;
        }
        const file_basics b = entry_of(*o).basics;
        // Held once: remove, close_it and the handle's closing each carry it, a copy of a pointer and not of the reply.
        const auto done_at = std::make_shared<const std::function<void(uint32_t)>>([this, vid, q, b, r = std::move(r)](
                                                                                       uint32_t st2)
        {
            if (open* p = open_of(vid); p && p->renamed && st2 == status::success && !p->delete_on_close)
                if (const fs::share* psh = share_of(*p))
                    m_store.attributes_touched(who_of(*p), *psh, p->key);
            // A lock that waits on this open ends with it, never having been granted (smbtorture's cancel).
            // A CHANGE_NOTIFY on it ends with NOTIFY_CLEANUP (MS-SMB2 3.3.5.10), a lock that waited unlocked.
            const holding_after hold(*this);
            end_waiting(hold, [vid](const waiting& p) { return p.notify && p.vid == vid; }, status::notify_cleanup);
            end_waiting(hold, [vid](const waiting& p) { return p.pipe_read && p.vid == vid; }, status::pipe_broken);
            end_waiting(hold, [vid](const waiting& p) { return p.vid == vid; }, status::range_not_locked);
            drop_open(vid);
            r(st2, st2 == status::success ? build_close(q.flags, b) : std::string{});
        });
        const auto done = [done_at](uint32_t st2) { (*done_at)(st2); };
        const auto remove = [this, alive, vid, done]()
        {
            open* p = open_of(vid);
            const fs::share* sh = p ? share_of(*p) : nullptr;
            if (!sh)
            {
                done(status::file_closed);
                return;
            }
            // A stream's delete takes the stream, never its file.
            if (!p->stream.empty())
            {
                m_store.write_stream(who_of(*p), *sh, p->key, p->stream, {}, true, [this, alive, done](fs::fs_err e)
                {
                    if (*alive)
                        done(e == fs::fs_err::ok || e == fs::fs_err::not_found ? status::success : status_of(e));
                });
                return;
            }
            // A delete in the recycle view takes every version: the file is gone for good.
            if (p->recycled)
            {
                m_store.purge(who_of(*p), *sh, p->key, [this, alive, done](fs::fs_err e)
                {
                    if (*alive)
                        done(e == fs::fs_err::ok ? status::success : status_of(e));
                });
                return;
            }
            // Refused as the store refuses it: a removal the user's policies do not allow is ACCESS_DENIED, not an
            // I/O error (test_storage_drive_smb_auth "ben's del is refused").
            m_store.remove(who_of(*p), *sh, p->key, false, [this, alive, done](fs::fs_err e)
            {
                if (*alive)
                    done(e == fs::fs_err::ok ? status::success : status_of(e));
            });
        };
        // A file is removed when its last open closes, whichever open it was set to be removed through (MS-FSA
        // 2.1.5.4): this open's delete-on-close makes it delete-pending, and shard 0 says whether this was the last.
        if (st == status::success && o->handle && !o->directory)
        {
            const auto hd = o->handle;
            const bool doc = o->delete_on_close;
            // A named stream's open: the stream goes when this was the last open of it set to be removed, and its
            // file too when the file was to be removed and this was the last open of it or its streams.
            const bool stream = !o->stream.empty();
            const auto remove_file = [this, alive, vid]()
            {
                open* p = open_of(vid);
                if (const fs::share* sh = p ? share_of(*p) : nullptr)
                    m_store.remove(who_of(*p), *sh, p->key, false, [](fs::fs_err) {});
            };
            const auto close_it = [alive, hd, doc, stream, done, remove, remove_file]()
            {
                hd->closing([alive, hd, doc, stream, done, remove, remove_file](bool remove_now, bool kept)
                {
                    if (!*alive)
                        return;
                    if (stream && kept && remove_now)
                        remove_file();
                    if (stream ? (kept ? hd->stream_removed() : doc) : (kept ? remove_now : doc))
                        remove();
                    else
                        done(status::success);
                });
            };
            if (doc)
                hd->set_delete_pending(true, [close_it](fs::fs_err) { close_it(); });
            else
                close_it();
            return;
        }
        if (st != status::success || !o->delete_on_close)
        {
            done(st);
            return;
        }
        remove();
    }, visible_close);
}

void connection::do_read(const std::shared_ptr<work>& w, const header& h, uint64_t vid, std::string_view msg, reply r)
{
    read_req q;
    open* o = open_of(vid);
    if (!parse_read(msg, q) || !o)
    {
        r(status::invalid_parameter, {});
        return;
    }
    if (o->pipe)
    {
        // A message longer than the read is given in parts, each but the last with BUFFER_OVERFLOW. A pipe with
        // nothing in it has the read wait for its next answer (as Windows' and Samba's do, smbtorture smb2.credits'
        // ipc reads), within what may wait at once.
        if (o->pipe_out.empty())
        {
            if (pending_on(w->channel) >= max_pending)
            {
                r(status::insufficient_resources, {});
                return;
            }
            const uint64_t aid = m_next_async++;
            waiting p;
            p.req = h;
            p.sealed = w->sealed;
            p.channel = w->channel;
            p.vid = vid;
            p.pipe_read = true;
            p.read_length = q.length;
            m_pending.emplace(aid, std::move(p));
            w->async_id = aid;
            w->went_async.push_back(aid);
            r(status::pending, {});
            return;
        }
        const size_t n = std::min<size_t>(q.length, o->pipe_out.size());
        std::string body = build_read_head(static_cast<uint32_t>(n));
        body.append(o->pipe_out, 0, n);
        o->pipe_out.erase(0, n);
        r(o->pipe_out.empty() ? status::success : status::buffer_overflow, std::move(body));
        return;
    }
    if (o->directory)
    {
        r(status::invalid_device_request, {});
        return;
    }
    if (!(o->access & access_reads_data))
    {
        r(status::access_denied, {});
        return;
    }
    if (q.length > max_io)
    {
        r(status::invalid_parameter, {});
        return;
    }
    // An offset is a signed 64-bit one (MS-FSA's LARGE_INTEGER): past INT64_MAX, or a range that ends past it, is no
    // range (smbtorture smb2.rw.invalid, as Windows answers).
    if (q.offset > uint64_t{INT64_MAX} || q.length > uint64_t{INT64_MAX} - q.offset)
    {
        r(status::invalid_parameter, {});
        return;
    }
    // Nothing asked is nothing read, at whatever offset within it.
    if (q.length == 0 && q.minimum == 0)
    {
        r(status::success, build_read_head(0));
        return;
    }
    // A named stream's bytes are held by the open.
    if (!o->stream.empty())
    {
        const uint64_t size = o->stream_bytes.size();
        if (q.offset >= size && (q.length > 0 || q.offset > size))
        {
            r(status::end_of_file, {});
            return;
        }
        const size_t n = static_cast<size_t>(std::min<uint64_t>(q.length, size - q.offset));
        if (n < q.minimum)
        {
            r(status::end_of_file, {});
            return;
        }
        std::string body = build_read_head(static_cast<uint32_t>(n));
        body.append(o->stream_bytes, static_cast<size_t>(q.offset), n);
        r(status::success, std::move(body));
        return;
    }
    if (o->handle && o->handle->blocked(q.offset, q.length, false))
    {
        r(status::file_lock_conflict, {});
        return;
    }
    uint64_t size = o->staging ? o->staging->size() : o->n.size;
    if (!o->staging && o->handle)
        o->handle->staged_size(size);
    if (q.offset >= size && (q.length > 0 || q.offset > size))
    {
        r(status::end_of_file, {});
        return;
    }
    // The answer is made where the bytes are read into: room before them for the frame's length, a transform header
    // when the frame is sealed and the answer's header, when the READ is the frame's one message, and its own head.
    const size_t room = w->parts.size() == 1 ? 4 + (w->sealed ? transform_size : 0) + header_size : 0;
    const size_t head = room + read_head_size;
    w->compress = room && m_compress_send.algorithm && ((q.flags & read_request_compressed) || m_wan);
    // A buffer of a sent answer's when one is kept (spare_buffers, H8): no fault-and-zero of a fresh MiB per READ.
    auto buf = std::make_shared<std::string>();
    socketley::spare::take(*buf, head + q.length);
    socketley::string_room(*buf, head + q.length);
    char* dst = buf->data() + head;
    auto alive = m_alive;
    const auto give = [this, alive, q, r, buf, room, head](fs::fs_err e, uint32_t got)
    {
        if (!*alive)
            return;
        if (e != fs::fs_err::ok)
        {
            r(status_of(e), {});
            return;
        }
        // Nothing where the file was said to have bytes is the end of it, never a success a client waits on.
        if (got < q.minimum || (got == 0 && q.length > 0))
        {
            r(status::end_of_file, {});
            return;
        }
        if (m_cfg.counters)
            m_cfg.counters->bytes_read += got;
        const std::string h = build_read_head(got);
        std::memcpy(buf->data() + room, h.data(), h.size());
        buf->resize(head + got);
        r(status::success, answer_body(std::move(*buf), room));
    };
    if (!read_open(*o, q.offset, q.length, dst, give))
        r(status::file_closed, {});
}

bool connection::read_open(open& o, uint64_t off, uint32_t len, char* dst, std::function<void(fs::fs_err, uint32_t)> give)
{
    if (!o.version_id.empty())
    {
        const fs::share* sh = share_of(o);
        if (!sh)
            return false;
        m_store.read_version(who_of(o), *sh, o.key, o.version_id, off, len, dst, std::move(give));
        return true;
    }
    if (o.staging)
    {
        o.staging->read_into(off, len, dst, std::move(give));
        return true;
    }
    // Through the handle, which reads the file as it was opened when its key is gone or renamed by another client;
    // held by the read, which another frame's CLOSE may come before.
    if (o.handle)
    {
        auto hd = o.handle;
        hd->read_into(off, len, dst, [hd, give = std::move(give)](fs::fs_err e, uint32_t got) { give(e, got); });
        return true;
    }
    const fs::share* sh = share_of(o);
    if (!sh)
        return false;
    m_store.read_into(who_of(o), *sh, o.key, off, len, dst, std::move(give));
    return true;
}

void connection::do_write(const std::shared_ptr<work>& w, uint64_t vid, std::string_view msg, reply r)
{
    write_req q;
    open* o = open_of(vid);
    if (!parse_write(msg, q) || !o)
    {
        r(status::invalid_parameter, {});
        return;
    }
    if (o->pipe)
    {
        // A client that writes requests and reads no answer is held to what one answer may be (audit full-1 M4).
        if (o->pipe_out.size() >= max_pipe_unread)
        {
            r(status::pipe_busy, {});
            return;
        }
        std::string a = o->pipe->answer(q.data);
        if (a.empty())
        {
            r(status::pipe_disconnected, {});
            return;
        }
        o->pipe_out += a;
        r(status::success, build_write(static_cast<uint32_t>(q.data.size())));
        serve_pipe_reads(vid);
        return;
    }
    if (o->directory || !o->writable || !(o->access & access_writes_data))
    {
        // Refused; the level II oplocks of the file (the writer's own among them) are broken all the same, as Windows
        // breaks them before it looks at the access (smbtorture smb2.oplock.batch9, batch9a). A cache broken gives no
        // client any right.
        if (!o->directory && o->handle)
            o->handle->written();
        r(status::access_denied, {});
        return;
    }
    // An offset of all ones is the end of the file for an open that may only append (MS-SMB2 3.3.5.13); any other
    // past INT64_MAX, a range that ends past it, or bytes that end past MAXFILESIZE (16 TiB less 64 KiB) are no
    // range: INVALID_PARAMETER, as Windows answers (smbtorture smb2.rw.invalid). Nothing written is nothing done.
    const bool to_end = q.offset == ~uint64_t{0} && (o->access & 0x4u) && !(o->access & 0x2u);
    if (!to_end)
    {
        constexpr uint64_t max_file_size = 0xfffffff0000ull;
        const uint64_t n = q.data.size();
        if (q.offset > uint64_t{INT64_MAX} || n > uint64_t{INT64_MAX} - q.offset || (n && q.offset + n > max_file_size))
        {
            r(status::invalid_parameter, {});
            return;
        }
        if (!n)
        {
            r(status::success, build_write(0));
            return;
        }
    }
    // Nothing past the largest object the store keeps (audit R12-H2).
    if (const uint64_t max = m_store.max_file_bytes();
        !to_end && (q.offset > max || q.data.size() > max - q.offset))
    {
        r(status::file_too_large, {});
        return;
    }
    if (!o->stream.empty())
    {
        const uint64_t at = q.offset == ~uint64_t{0} ? o->stream_bytes.size() : q.offset;
        if (at > fs::stream_max || q.data.size() > fs::stream_max - at)
        {
            r(status::disk_full, {});
            return;
        }
        if (const uint64_t end = at + q.data.size(); end > o->stream_bytes.size() && !stream_room(end - o->stream_bytes.size()))
        {
            r(status::insufficient_resources, {});
            return;
        }
        // Every other client's cache of the stream is stale now.
        if (o->handle)
            o->handle->written();
        if (o->stream_bytes.size() < at + q.data.size())
            o->stream_bytes.resize(static_cast<size_t>(at + q.data.size()));
        std::memcpy(o->stream_bytes.data() + at, q.data.data(), q.data.size());
        o->n.size = o->stream_bytes.size();
        o->dirty = true;
        r(status::success, build_write(static_cast<uint32_t>(q.data.size())));
        return;
    }
    // The data is passed on in the bytes the frame came in, which the write holds until it is done.
    const std::string_view data = q.data;
    std::shared_ptr<const void> keep = w->buf;
    auto alive = m_alive;
    staged(vid, [this, alive, vid, q, data, keep, r](uint32_t st)
    {
        if (!*alive)
            return;
        open* p = open_of(vid);
        if (st != status::success || !p)
        {
            r(p ? st : status::file_closed, {});
            return;
        }
        // An offset of all ones writes at the end, as a file opened to append asks (MS-SMB2 3.3.5.13).
        const uint64_t at = q.offset == ~uint64_t{0} ? p->staging->size() : q.offset;
        if (p->handle && p->handle->blocked(at, data.size(), true))
        {
            r(status::file_lock_conflict, {});
            return;
        }
        write_staged(*p, vid, at, data, keep, [this, alive, n = data.size(), r](fs::fs_err e)
        {
            if (*alive && e == fs::fs_err::ok && m_cfg.counters)
                m_cfg.counters->bytes_written += n;
            r(e == fs::fs_err::ok ? status::success
              : e == fs::fs_err::too_large ? status::file_too_large : status::disk_full,
              e == fs::fs_err::ok ? build_write(static_cast<uint32_t>(n)) : std::string{});
        });
    });
}

void connection::write_staged(open& p, uint64_t vid, uint64_t at, std::string_view data, std::shared_ptr<const void> keep,
                              std::function<void(fs::fs_err)> done)
{
    p.dirty = true;
    ++p.writes;
    ++p.writes_out;
    p.last_write_ms = m_now() / 10000;
    hold_write_time(p);
    // Every other client's cached reads and writes of the file are stale now.
    if (p.handle)
        p.handle->written();
    auto alive = m_alive;
    p.staging->write_kept(at, data, std::move(keep), [this, alive, vid, done = std::move(done)](fs::fs_err e)
    {
        if (!*alive)
            return;
        // Quiet is counted from the last write answered: one the disk holds up is no pause of the client's.
        if (open* o = open_of(vid))
        {
            if (o->writes_out)
                --o->writes_out;
            o->last_write_ms = m_now() / 10000;
            wrote_through(*o);
        }
        done(e);
    });
}

void connection::copy_staged(open& p, uint64_t vid, std::shared_ptr<fs::handle> src, uint64_t from, uint64_t len,
                             uint64_t at, std::function<void(fs::fs_err)> done)
{
    p.dirty = true;
    ++p.writes;
    ++p.writes_out;
    p.last_write_ms = m_now() / 10000;
    hold_write_time(p);
    if (p.handle)
        p.handle->written();
    auto alive = m_alive;
    p.staging->copy_from(std::move(src), from, len, at, [this, alive, vid, done = std::move(done)](fs::fs_err e)
    {
        if (!*alive)
            return;
        if (open* o = open_of(vid))
        {
            if (o->writes_out)
                --o->writes_out;
            o->last_write_ms = m_now() / 10000;
            wrote_through(*o);
        }
        done(e);
    });
}

void connection::wrote_through(open& o)
{
    // A handle that fixed the time leaves it where it stood before its write; any other's write is the file's time.
    if (o.staging)
    {
        if (!o.write_time_fixed)
            o.staging->time_moved();
        else if (o.held_set)
            o.staging->time_is(o.held_ft, o.held_sub);
    }
    took_write_time(o);
}

void connection::hold_write_time(open& o)
{
    o.held_set = o.write_time_fixed && o.staging && o.staging->mtime_ft(o.held_ft, o.held_sub);
}

void connection::took_write_time(open& o)
{
    // The file's last write time is its last write's (or size change's) from now on, as the staging keeps it and its
    // commit writes it: what GETINFO and CLOSE show until then, as Windows does (smbtorture smb2.timestamps.delayed-*).
    if (o.directory)
        return;
    int64_t ft = 0;
    uint8_t sub = 0;
    const fs::share* sh = share_of(o);
    // Its own staging's, else that of another open of the file on this shard.
    if ((o.staging && o.staging->mtime_ft(ft, sub)) || (sh && m_store.live_mtime(*sh, o.key, ft, sub)))
    {
        o.n.mtime_ms = fs::ms_of_filetime_floor(ft, &o.n.mtime_sub_ns);
        o.n.mtime_sub_ns += sub;
    }
    // A change that was no write (an allocation size set) moved the change time alone: the later of it and the
    // modify time, on every handle (smbtorture smb2.timestamps.modern_write_time_update-2).
    if (int64_t ct = 0; (o.staging && o.staging->ctime_ft(ct)) || (sh && m_store.live_ctime(*sh, o.key, ct)))
    {
        o.n.changed_ft = std::max(ct, fs::filetime_of_ms_sub(o.n.mtime_ms, o.n.mtime_sub_ns));
        o.n.times_set |= fs::time_changed;
    }
}

void connection::do_flush(uint64_t vid, reply r)
{
    auto alive = m_alive;
    commit(vid, [this, alive, r](uint32_t st)
    {
        if (!*alive)
            return;
        // What this connection made, removed or renamed before, its syncs left for this FLUSH (names_until_flush).
        if (st != status::success || !m_names_unsynced)
        {
            r(st, st == status::success ? build_empty() : std::string{});
            return;
        }
        m_names_unsynced = false;
        m_store.sync_names([this, alive, r](fs::fs_err e)
        {
            if (*alive)
                r(e == fs::fs_err::ok ? status::success : status_of(e), e == fs::fs_err::ok ? build_empty() : std::string{});
        });
    });
}

// ─── Listings and information ───────────────────────────────────────────────

void connection::do_query_directory(uint64_t vid, std::string_view msg, reply r)
{
    query_directory_req q;
    open* o = open_of(vid);
    if (!parse_query_directory(msg, q) || !o)
    {
        r(status::invalid_parameter, {});
        return;
    }
    if (!o->directory)
    {
        r(status::invalid_parameter, {});
        return;
    }
    if (!listing_class(q.info_class) || (q.info_class == fi_posix && !m_posix))
    {
        r(status::invalid_info_class, {});
        return;
    }
    bool first = false;
    if ((q.flags & (dir_restart | dir_reopen)) || !o->listing_started || q.pattern != o->pattern)
    {
        o->listing_started = true;
        o->listed.clear();
        o->listed_at = 0;
        o->list_after.clear();
        o->listing_more = true;
        o->pattern = q.pattern;
        o->matcher = fs::dos_pattern(q.pattern);
        first = true;
        // A folder lists itself and its parent first, as NTFS does.
        for (const char* dot : {".", ".."})
            if (o->matcher.matches(dot))
            {
                fs::entry e;
                e.name = dot;
                e.n.err = fs::fs_err::ok;
                e.n.directory = true;
                e.n.mtime_ms = o->n.mtime_ms;
                o->listed.push_back(std::move(e));
            }
        // The share's root shows its recycle view as a folder.
        if (const fs::share* sh = share_of(*o); sh && !sh->recycle.empty() && !o->at_ms && !o->recycled &&
                                                 o->key == sh->prefix)
        {
            fs::entry e;
            e.name = sh->recycle;
            e.n.err = fs::fs_err::ok;
            e.n.directory = true;
            e.n.file_id = fs::default_file_id(sh->bucket, sh->prefix + sh->recycle + "/");
            o->listed.push_back(std::move(e));
        }
    }
    fill_listing(vid, q, {}, 0, first, std::move(r));
}

void connection::fill_listing(uint64_t vid, query_directory_req q, std::string out, size_t last, bool first, reply r)
{
    open* o = open_of(vid);
    if (!o)
    {
        r(status::file_closed, {});
        return;
    }
    const uint32_t max = std::min<uint32_t>(q.output_length, static_cast<uint32_t>(max_io));
    while (o->listed_at < o->listed.size())
    {
        const fs::entry& e = o->listed[o->listed_at];
        if (!o->matcher.matches(e.name))
        {
            ++o->listed_at;
            continue;
        }
        info_entry ie;
        ie.name = e.name;
        ie.basics = basics_of(e.n);
        ie.directory = e.n.directory;
        ie.reparse_tag = e.n.link.empty() ? 0 : reparse_tag_symlink;
        if (m_aapl)
        {
            const fs::share* sh = share_of(*o);
            ie.aapl = true;
            ie.max_access = sh && !sh->read_only && !o->at_ms && !o->recycled ? 0x001F01FF : 0x001200A9;
            // The 32 bytes of FinderInfo as READ_DIR_ATTR packs them: a file's type, creator and flags, a folder's
            // flags; then the extended flags and the date added from the extended half.
            if (e.n.finder.size() == 32)
            {
                const std::string& f = e.n.finder;
                ie.finder16 = e.n.directory ? std::string(8, '\0') + f.substr(8, 2) : f.substr(0, 10);
                ie.finder16 += f.substr(24, 2);
                ie.finder16 += f.substr(20, 4);
            }
        }
        ie.file_id = e.n.file_id ? e.n.file_id : std::hash<std::string>{}(o->key + e.name);
        if (q.info_class == fi_posix)
        {
            const fs::share* psh = share_of(*o);
            const bool ro = !psh || psh->read_only;
            ie.posix_mode = e.n.has_posix ? e.n.mode & 07777 : e.n.directory ? (ro ? 0555 : 0755) : (ro ? 0444 : 0644);
            ie.uid = e.n.has_posix ? e.n.uid : o->posix_uid;
            ie.gid = e.n.has_posix ? e.n.gid : o->posix_gid;
        }
        if (!append_entry(out, last, q.info_class, ie, max))
        {
            if (out.empty())
            {
                r(status::buffer_overflow, {});
                return;
            }
            r(status::success, build_buffer_resp(out));
            return;
        }
        ++o->listed_at;
        if (q.flags & dir_single)
        {
            r(status::success, build_buffer_resp(out));
            return;
        }
    }
    if (!o->listing_more)
    {
        if (out.empty())
            r(first ? status::no_such_file : status::no_more_files, {});
        else
            r(status::success, build_buffer_resp(out));
        return;
    }
    // The next page of the store's names.
    const fs::share* sh = share_of(*o);
    if (!sh)
    {
        r(status::file_closed, {});
        return;
    }
    auto alive = m_alive;
    auto on_page = [this, alive, vid, q, out = std::move(out), last, first, r](fs::fs_err e, std::vector<fs::entry> page,
                                                                            std::string next) mutable
    {
        if (!*alive)
            return;
        open* p = open_of(vid);
        if (!p)
        {
            r(status::file_closed, {});
            return;
        }
        if (e != fs::fs_err::ok)
        {
            r(status_of(e), {});
            return;
        }
        p->listed.erase(p->listed.begin(), p->listed.begin() + static_cast<std::ptrdiff_t>(p->listed_at));
        p->listed_at = 0;
        // A key's name no Windows name can stand for (an empty one of "a//b", ".", a NUL) is left out, or one key
        // would break the whole folder's listing (audit R12-H6); the rest are written as SFM writes them.
        // A POSIX open lists them as they are (B75), a name with a NUL left out all the same.
        for (fs::entry& x : page)
            if (x.name = p->posix ? (x.name.find('\0') == std::string::npos ? x.name : std::string())
                                  : fs::windows_name(x.name);
                !x.name.empty())
                p->listed.push_back(std::move(x));
        p->listing_more = !next.empty();
        p->list_after = std::move(next);
        fill_listing(vid, q, std::move(out), last, first, r);
    };
    // A folder of the recycle view lists what was removed in it, and its folders, in one page.
    if (o->recycled)
        m_store.removed(who_of(*o), *sh, o->key,
                        [on_page = std::move(on_page), bucket = sh->bucket, folder = o->key](
                            fs::fs_err e, std::vector<std::pair<std::string, fs::version_entry>> got) mutable
        {
            std::vector<fs::entry> page;
            for (auto& [k, v] : got)
            {
                fs::entry x;
                const bool dir = !k.empty() && k.back() == '/';
                x.name = k.substr(folder.size(), k.size() - folder.size() - (dir ? 1 : 0));
                x.n.err = fs::fs_err::ok;
                x.n.directory = dir;
                x.n.size = v.size;
                x.n.mtime_ms = v.mtime_ms;
                x.n.etag = v.etag;
                x.n.file_id = fs::default_file_id(bucket, k);
                if (!x.name.empty())
                    page.push_back(std::move(x));
            }
            on_page(e, std::move(page), {});
        });
    // A folder opened at a time is listed as it was then, in one page.
    else if (o->at_ms)
        m_store.list_at(who_of(*o), *sh, o->key, o->at_ms, 10000,
                        [on_page = std::move(on_page)](fs::fs_err e, std::vector<fs::entry> page) mutable
        {
            on_page(e, std::move(page), {});
        });
    else
        m_store.list(who_of(*o), *sh, o->key, o->list_after, list_page, std::move(on_page));
}

void connection::do_query_info(uint64_t vid, std::string_view msg, reply r)
{
    query_info_req q;
    open* o = open_of(vid);
    if (!parse_query_info(msg, q) || !o)
    {
        r(status::invalid_parameter, {});
        return;
    }
    // A time another handle set on the file since, which its staging holds, is this one's too.
    took_write_time(*o);
    const auto give = [q, r](std::string data)
    {
        if (data.empty())
        {
            r(status::invalid_info_class, {});
            return;
        }
        if (data.size() > q.output_length)
        {
            // Less than a class's fixed part is no answer at all (INFO_LENGTH_MISMATCH); of a name or list after
            // it, as much as there is room for (BUFFER_OVERFLOW) (MS-SMB2 3.3.5.20, smbtorture getinfo buffercheck).
            if (q.output_length < fixed_part(q.type, q.info_class, data.size()))
            {
                r(status::info_length_mismatch, {});
                return;
            }
            data.resize(q.output_length);
            r(status::buffer_overflow, build_buffer_resp(data));
            return;
        }
        r(status::success, build_buffer_resp(data));
    };
    // What a class needs of the open's access, as smbtorture getinfo_access measured Windows: FileBasic, FileAll,
    // FileNetworkOpen and FileAttributeTag FILE_READ_ATTRIBUTES, FileFullEa FILE_READ_EA, a security descriptor
    // READ_CONTROL; the others none (smbtorture smb2.streams.attributes1, getinfo_access).
    if (!o->pipe)
    {
        uint32_t needs = 0;
        if (q.type == info_file)
            switch (q.info_class)
            {
                case fi_basic: case fi_all: case fi_network_open: case fi_attribute_tag: needs = 0x00000080; break;
                case fi_full_ea:                                                    needs = 0x00000008; break;
                default:                                                            break;
            }
        else if (q.type == info_security)
            needs = 0x00020000;
        if (needs && !(entry_of(*o).access & needs))
        {
            r(status::access_denied, {});
            return;
        }
    }
    if (q.type == info_file)
    {
        // The name from the share's root, '\' between names and before the first.
        const fs::share* sh = share_of(*o);
        std::string rel = o->key.substr(sh ? std::min(sh->prefix.size(), o->key.size()) : 0);
        if (!rel.empty() && rel.back() == '/')
            rel.pop_back();
        std::replace(rel.begin(), rel.end(), '/', '\\');
        // A file's extended attributes, its user metadata (fs_xattr).
        if (q.info_class == fi_full_ea)
        {
            if (!sh || o->directory)
            {
                r(status::no_eas_on_file, {});
                return;
            }
            auto alive = m_alive;
            m_store.xattrs(who_of(*o), *sh, o->key, [this, alive, r, give](fs::fs_err e,
                                                                         std::vector<std::pair<std::string, std::string>> eas)
            {
                if (!*alive)
                    return;
                if (e != fs::fs_err::ok || eas.empty())
                {
                    r(e == fs::fs_err::ok || e == fs::fs_err::not_found || e == fs::fs_err::not_supported
                          ? status::no_eas_on_file : status_of(e), {});
                    return;
                }
                give(full_ea_list(eas));
            });
            return;
        }
        // A file's own bytes and its named streams.
        if (q.info_class == fi_stream && !o->directory && !o->pipe && !o->recycled && !o->at_ms)
        {
            stream_list(*o, [r, give](uint32_t st, std::string data)
            {
                if (st != status::success)
                    r(st, {});
                else
                    give(std::move(data));
            });
            return;
        }
        // No file has an 8.3 name (listings give none): not supported, which smbclient's allinfo and Windows' dir /x
        // pass over, where an unknown class ends allinfo.
        if (q.info_class == fi_alternate_name)
        {
            r(status::not_supported, {});
            return;
        }
        // A folder's streams are none, which is an answer and not an unknown class.
        if (q.info_class == fi_stream && o->directory)
        {
            r(status::success, build_buffer_resp({}));
            return;
        }
        // FileNormalizedNameInformation (3.1.1 only, as Windows 10 1803 has it): the name from the share's root without
        // the '\' before it, the root's empty, a stream's after its file's (smbtorture smb2.getinfo.normalized).
        if (q.info_class == fi_normalized_name)
        {
            if (m_dialect < dialect_311)
            {
                r(status::not_supported, {});
                return;
            }
            give(file_info(q.info_class, entry_of(*o), o->stream.empty() ? rel : rel + ":" + o->stream));
            return;
        }
        give(file_info(q.info_class, entry_of(*o), "\\" + rel));
        return;
    }
    if (q.type == info_filesystem)
    {
        const fs::share* sh = share_of(*o);
        if (!sh)
        {
            r(status::file_closed, {});
            return;
        }
        const std::string label = sh->name;
        auto alive = m_alive;
        m_store.space(who_of(*o), *sh, [this, alive, q, label, give](uint64_t total, uint64_t free)
        {
            if (!*alive)
                return;
            volume v;
            v.label = label;
            v.serial = static_cast<uint32_t>(std::hash<std::string>{}(label));
            v.created = m_cfg.start_time;
            // An unbounded share says 1 TiB, half of it free, as no client takes "unlimited".
            v.total_units = (total ? total : (1ull << 40)) / 4096;
            v.free_units = v.caller_free_units = (total ? free : (1ull << 39)) / 4096;
            give(fs_info(q.info_class, v));
        });
        return;
    }
    if (q.type == info_security)
    {
        // A SACL needs SeSecurityPrivilege, which no user of a drive holds.
        if (q.additional & sec_sacl)
        {
            r(status::privilege_not_held, {});
            return;
        }
        const uint32_t room = q.output_length, additional = q.additional;
        security_of(*o, additional, [r, room, additional](uint32_t st, security_desc d)
        {
            if (st != status::success)
            {
                r(st, {});
                return;
            }
            const std::string bytes = build_security(d, additional);
            // Too small a buffer is told the size it needs (MS-SMB2 3.3.5.20.3), as a client asks first with little.
            if (bytes.size() > room)
            {
                std::string e;
                put16(e, 9);
                e.append(2, '\0');
                put32(e, 4);
                put32(e, static_cast<uint32_t>(bytes.size()));
                r(status::buffer_too_small, e);
                return;
            }
            r(status::success, build_buffer_resp(bytes));
        });
        return;
    }
    if (q.type == info_quota)
    {
        // QUERY_QUOTA_INFO (MS-SMB2 2.2.37.1, MS-FSCC 2.4.36): the signed-in user's entry -- its use of the share and
        // the share's bound, both from its space; the SIDs asked of are all answered by that one, as the drive keeps
        // no quota per SID, and the next ask without RestartScan is at the end.
        const fs::share* sh = share_of(*o);
        if (!sh)
        {
            r(status::file_closed, {});
            return;
        }
        const bool restart = q.input.size() >= 2 && q.input[1] != 0;
        if (o->quota_told && !restart)
        {
            r(status::no_more_entries, {});
            return;
        }
        o->quota_told = true;
        const fs::who w = who_of(*o);
        const uint32_t room = q.output_length;
        auto alive = m_alive;
        // The user's SID as the descriptor and \lsarpc give it: of the account the sign-in found, not of the name signed
        // in with (an access key, a principal), so the Quota tab names the entry.
        m_store.rights(w, *sh, o->key, [this, alive, w, share = *sh, room, r, give](fs::fs_err err, fs::rights_view v)
        {
            if (!*alive)
                return;
            // A backing that keeps no rights names the entry by the name signed in with.
            if (err != fs::fs_err::ok && err != fs::fs_err::not_supported)
            {
                r(status_of(err), {});
                return;
            }
            const std::string me = sid_bytes(user_sid(err != fs::fs_err::ok || v.caller.empty() ? w.user : v.caller));
            m_store.space(w, share, [this, alive, me, room, r, give](uint64_t total, uint64_t free)
            {
                if (!*alive)
                    return;
                std::string e;
                put32(e, 0);
                put32(e, static_cast<uint32_t>(me.size()));
                put64(e, m_now());
                put64(e, total ? total - std::min(free, total) : 0);
                // A share without a bound has none here either (-1).
                put64(e, total ? total : ~uint64_t{0});
                put64(e, total ? total : ~uint64_t{0});
                e += me;
                if (e.size() > room)
                {
                    r(status::buffer_too_small, {});
                    return;
                }
                give(std::move(e));
            });
        });
        return;
    }
    r(status::not_supported, {});
}

void connection::describe(std::vector<session_view>& sessions, std::vector<open_view>& opens) const
{
    for (const auto& [id, s] : m_sessions)
    {
        if (!s.valid)
            continue;
        session_view v;
        v.id = id;
        v.user = s.who.user;
        v.address = m_peer;
        v.device = s.who.device;
        v.guest = s.guest;
        v.sealed = s.encrypt;
        v.dialect = m_dialect;
        v.began_ms = s.began_ms;
        v.trees = s.trees.size();
        for (const auto& [vid, o] : m_opens)
            if (o.session == id)
                ++v.opens;
        sessions.push_back(std::move(v));
    }
    for (const auto& [vid, o] : m_opens)
    {
        const auto s = m_sessions.find(o.session);
        if (s == m_sessions.end() || o.pipe)
            continue;
        open_view v;
        v.session = o.session;
        v.user = s->second.who.user;
        if (const auto t = s->second.trees.find(o.tree); t != s->second.trees.end())
            v.share = t->second.share.name;
        v.key = o.key;
        v.stream = o.stream;
        v.directory = o.directory;
        v.writable = o.writable;
        v.cached = o.cached;
        opens.push_back(std::move(v));
    }
}

void connection::gauges(smb_gauges& g) const
{
    for (const auto& [vid, o] : m_opens)
        if (o.watch_asked)
            ++g.watchers;
    g.credits += m_seq_high - m_seq_low;
    for (const auto& [id, ch] : m_channels)
        g.credits += ch.seq_high - ch.seq_low;
}

uint16_t connection::cipher() const
{
    return m_cipher ? m_cipher : cipher_aes128_ccm;
}

std::string connection::seal_out(uint64_t sid, std::string_view encrypt_key, uint64_t& nonce, std::string_view msg)
{
    const uint16_t c = cipher();
    if (m_cfg.counters && c < m_cfg.counters->sealed_out.size())
        m_cfg.counters->sealed_out[c] += msg.size();
    return seal_message(c, encrypt_key, ++nonce, sid, msg);
}

bool connection::matches(std::string_view who) const
{
    if (who.empty())
        return false;
    // The address without its port matches too.
    const std::string_view host = std::string_view(m_peer).substr(0, m_peer.rfind(':') == std::string::npos
                                                                         ? m_peer.size() : m_peer.rfind(':'));
    if (who == m_peer || who == host)
        return true;
    for (const auto& [id, s] : m_sessions)
    {
        char hex[17];
        std::snprintf(hex, sizeof hex, "%016llx", static_cast<unsigned long long>(id));
        if (s.valid && (who == s.who.user || who == hex))
            return true;
    }
    return false;
}

sid connection::user_sid(std::string_view name) const
{
    // Every signed-in user (`*`): Authenticated Users.
    if (name == "*")
        return {5, {11}};
    const auto part = [this](size_t at)
    {
        uint32_t v = 0;
        for (size_t i = 0; i < 4; ++i)
            v |= static_cast<uint32_t>(m_cfg.guid[at + i]) << (8 * i);
        return v;
    };
    // The default owner is the domain's Administrator (500); a user or a group:<name> a RID from its name, the same on
    // every shard, node and start, past the well-known ones.
    const uint32_t rid = name.empty() ? 500
                                      : 1000 + static_cast<uint32_t>(fs::default_file_id("sid", name) % 0x7FFFF000u);
    return {5, {21, part(0), part(4), part(8), rid}};
}

security_desc connection::computed_security(const fs::rights_view& v, bool directory) const
{
    security_desc d;
    d.has_owner = d.has_group = d.has_dacl = true;
    d.owner = user_sid(v.owner);
    d.group = user_sid({});
    d.group.subs.back() = 513;
    const uint8_t flags = directory ? ace_object_inherit | ace_container_inherit : 0;
    const auto mask_of = [](uint8_t g)
    {
        return (g & fs::grant_admin) ? mask_full : (g & fs::grant_write) ? mask_modify : (g & fs::grant_read) ? mask_read : 0u;
    };
    const auto add = [&d, flags](sid who, uint32_t mask)
    {
        if (!mask)
            return;
        for (ace& a : d.dacl)
            if (a.who == who)
            {
                a.mask |= mask;
                return;
            }
        d.dacl.push_back({ace_allowed, flags, mask, std::move(who)});
    };
    add(d.owner, mask_full);
    add({5, {32, 544}}, mask_full);
    if (!v.caller.empty())
        add(user_sid(v.caller), mask_of(v.caller_grants));
    for (const auto& [name, g] : v.named)
        add(user_sid(name), mask_of(g));
    // What \lsarpc calls them: the users and groups by their names, in the server's own domain.
    auto& names = *m_sid_names;
    if (names.size() < 4096)
    {
        const auto note = [&](std::string_view who)
        {
            if (who == "*")
                return;
            const bool group = who.starts_with("group:");
            names[sid_text(user_sid(who))] = {m_cfg.netbios_name,
                                              who.empty() ? std::string("Administrator")
                                                          : std::string(group ? who.substr(6) : who),
                                              static_cast<uint16_t>(group ? 2 : 1)};
        };
        note(v.owner);
        if (!v.caller.empty())
            note(v.caller);
        for (const auto& nm : v.named)
            note(nm.first);
        names[sid_text(d.group)] = {m_cfg.netbios_name, "Domain Users", 2};
    }
    return d;
}

void connection::security_of(open& o, uint32_t additional, std::function<void(uint32_t, security_desc)> cb)
{
    (void)additional;
    const fs::share* sh = share_of(o);
    if (!sh || o.pipe)
    {
        cb(sh ? status::invalid_device_request : status::file_closed, {});
        return;
    }
    auto alive = m_alive;
    const bool dir = o.directory;
    m_store.rights(who_of(o), *sh, o.key, [this, alive, dir, cb](fs::fs_err e, fs::rights_view v)
    {
        if (!*alive)
            return;
        if (e != fs::fs_err::ok)
        {
            cb(status_of(e), {});
            return;
        }
        cb(status::success, computed_security(v, dir));
    });
}

void connection::set_info_recycled(open& o, const set_info_req& q, reply r)
{
    const fs::share* sh = share_of(o);
    if (!sh)
    {
        r(status::file_closed, {});
        return;
    }
    if (q.type != info_file || o.directory || !(o.access & (access_delete | access_generic_all | access_maximum)))
    {
        r(status::access_denied, {});
        return;
    }
    if (q.info_class == fi_disposition || q.info_class == fi_disposition_ex)
    {
        if (q.buffer.empty())
        {
            r(status::info_length_mismatch, {});
            return;
        }
        o.delete_on_close = (q.buffer[0] & 1) != 0;
        r(status::success, build_set_info());
        return;
    }
    if (q.info_class != fi_rename)
    {
        r(status::access_denied, {});
        return;
    }
    if (q.buffer.size() < 20)
    {
        r(status::info_length_mismatch, {});
        return;
    }
    const bool replace = q.buffer[0] != 0;
    const uint32_t len = le32(q.buffer, 16);
    std::string name, path, to;
    if (len > q.buffer.size() - 20 || len % 2 || !unicode::from_utf16le(q.buffer.substr(20, len), name))
    {
        r(status::object_name_invalid, {});
        return;
    }
    while (!name.empty() && name.front() == '\\')
        name.erase(0, 1);
    if (fs::fs_err e = fs::windows_path(name, path);
        e != fs::fs_err::ok || (e = fs::path_to_key(path, '/', sh->prefix, false, to)) != fs::fs_err::ok)
    {
        r(status_of(e), {});
        return;
    }
    // Into the view is no restore.
    std::string first, view;
    if (unicode::fold(std::string_view(path).substr(0, path.find('/')), first) && unicode::fold(sh->recycle, view) &&
        first == view)
    {
        r(status::access_denied, {});
        return;
    }
    const uint64_t vid = o.id.volatile_id;
    const fs::share share = *sh;
    const fs::who who = who_of(o);
    const std::string key = o.key;
    auto alive = m_alive;
    // Restored where it was, then moved where it was dropped; the open reads the file it now is.
    m_store.restore(who, share, key, o.version_id, [this, alive, vid, who, share, key, to, replace, r](fs::fs_err e)
    {
        if (!*alive)
            return;
        const auto done = [this, alive, vid, to, r](fs::fs_err e2)
        {
            if (!*alive)
                return;
            if (e2 == fs::fs_err::ok)
                if (open* p = open_of(vid))
                {
                    p->key = to;
                    p->recycled = false;
                    p->version_id.clear();
                    p->delete_on_close = false;
                }
            r(e2 == fs::fs_err::ok ? status::success : status_of(e2),
              e2 == fs::fs_err::ok ? build_set_info() : std::string{});
        };
        if (e != fs::fs_err::ok || to == key)
        {
            done(e);
            return;
        }
        m_store.move(who, share, key, to, replace, done);
    });
}

void connection::do_set_info(const std::shared_ptr<work>& w, const header& h, uint64_t vid, std::string_view msg,
                             reply r)
{
    set_info_req q;
    open* o = open_of(vid);
    if (!parse_set_info(msg, q) || !o)
    {
        r(status::invalid_parameter, {});
        return;
    }
    // Nothing of the past is changed.
    if (o->at_ms)
    {
        r(status::media_write_protected, {});
        return;
    }
    if (o->recycled)
    {
        set_info_recycled(*o, q, std::move(r));
        return;
    }
    // A named stream: its own size, its delete, its rename within its file; the rest is its file's.
    if (!o->stream.empty() && q.type == info_file)
        switch (q.info_class)
        {
            case fi_disposition:
            case fi_disposition_ex:
                if (q.buffer.empty())
                {
                    r(status::info_length_mismatch, {});
                    return;
                }
                if (!o->writable)
                {
                    r(status::access_denied, {});
                    return;
                }
                o->delete_on_close = (q.buffer[0] & 1) != 0;
                r(status::success, build_set_info());
                return;
            case fi_end_of_file:
            {
                if (q.buffer.size() < 8)
                {
                    r(status::info_length_mismatch, {});
                    return;
                }
                const uint64_t size = le64(q.buffer, 0);
                if (!o->writable || size > fs::stream_max)
                {
                    r(o->writable ? status::disk_full : status::access_denied, {});
                    return;
                }
                if (size > o->stream_bytes.size() && !stream_room(size - o->stream_bytes.size()))
                {
                    r(status::insufficient_resources, {});
                    return;
                }
                o->stream_bytes.resize(static_cast<size_t>(size));
                o->n.size = size;
                o->dirty = true;
                r(status::success, build_set_info());
                return;
            }
            case fi_allocation:
                r(status::success, build_set_info());
                return;
            case fi_rename:
            {
                // A stream is renamed within its file: ":name" or ":name:$DATA" (MS-FSA 2.1.5.14.11.1). A name that
                // is a path is no stream's (SHARING_VIOLATION, as Windows answers smbtorture smb2.streams.rename2);
                // onto the file's own data ("::$DATA") is not had.
                std::string name;
                if (q.buffer.size() < 20 || le32(q.buffer, 16) > q.buffer.size() - 20 || le32(q.buffer, 16) % 2 ||
                    !unicode::from_utf16le(q.buffer.substr(20, le32(q.buffer, 16)), name))
                {
                    r(q.buffer.size() < 20 ? status::info_length_mismatch : status::object_name_invalid, {});
                    return;
                }
                if (name.empty() || name.front() != ':')
                {
                    r(status::sharing_violation, {});
                    return;
                }
                name.erase(0, 1);
                if (std::string tail; name.size() >= 6 && unicode::fold(std::string_view(name).substr(name.size() - 6), tail) &&
                                      tail == ":$data")
                    name.erase(name.size() - 6);
                if (name.empty())
                {
                    r(status::not_supported, {});
                    return;
                }
                if (name.size() > 255 || name.find_first_of(std::string_view(":/\\\0", 4)) != std::string::npos)
                {
                    r(status::object_name_invalid, {});
                    return;
                }
                const fs::share* sh = share_of(*o);
                if (!o->writable || !sh)
                {
                    r(sh ? status::access_denied : status::file_closed, {});
                    return;
                }
                const bool replace = q.buffer[0] != 0;
                const fs::share share = *sh;
                const fs::who who = who_of(*o);
                const std::string key = o->key;
                m_store.stream_names(who, share, key, [this, alive = m_alive, vid, who, share, key, name, replace, r](
                                                          fs::fs_err e, std::vector<std::string> names)
                {
                    if (!*alive)
                        return;
                    open* p = open_of(vid);
                    if (!p || (e != fs::fs_err::ok && e != fs::fs_err::not_found))
                    {
                        r(p ? status_of(e) : status::file_closed, {});
                        return;
                    }
                    // Names are one whatever their case, as Windows holds them.
                    std::string want, mine, have;
                    unicode::fold(name, want);
                    unicode::fold(p->stream, mine);
                    if (want == mine)
                    {
                        p->stream = name;
                        r(status::success, build_set_info());
                        return;
                    }
                    for (const std::string& n : names)
                        if (unicode::fold(n, have) && have == want && !replace)
                        {
                            r(status::object_name_collision, {});
                            return;
                        }
                    // The bytes under the new name first, then the old name gone: a failure between leaves both.
                    const std::string old = p->stream;
                    m_store.write_stream(who, share, key, name, p->stream_bytes, false,
                                         [this, alive, vid, who, share, key, name, old, r](fs::fs_err e2)
                    {
                        if (!*alive)
                            return;
                        if (e2 != fs::fs_err::ok)
                        {
                            r(status_of(e2), {});
                            return;
                        }
                        m_store.write_stream(who, share, key, old, {}, true, [this, alive, vid, name, r](fs::fs_err e3)
                        {
                            if (!*alive)
                                return;
                            if (open* x = open_of(vid); x && (e3 == fs::fs_err::ok || e3 == fs::fs_err::not_found))
                                x->stream = name;
                            r(e3 == fs::fs_err::ok || e3 == fs::fs_err::not_found ? status::success : status_of(e3),
                              e3 == fs::fs_err::ok || e3 == fs::fs_err::not_found ? build_set_info() : std::string{});
                        });
                    });
                });
                return;
            }
            default:
                break;
        }
    // A Security Descriptor is taken only when it says what the rights already do: they are changed in IAM, the
    // share file or the dashboard, not by a client (share_P76 6.2, reason 10); `robocopy /COPYALL` fails honestly here.
    if (q.type == info_security)
    {
        security_desc asked;
        if (!parse_security(q.buffer, asked))
        {
            r(status::invalid_security_descr, {});
            return;
        }
        if (q.additional & sec_sacl)
        {
            r(status::privilege_not_held, {});
            return;
        }
        const uint32_t parts = q.additional & (sec_owner | sec_group | sec_dacl);
        security_of(*o, parts, [asked, parts, r](uint32_t st, security_desc have)
        {
            if (st != status::success)
                r(st, {});
            else if (same_security(asked, have, parts))
                r(status::success, build_set_info());
            else
                r(status::access_denied, {});
        });
        return;
    }
    if (q.type != info_file)
    {
        r(status::success, build_set_info());
        return;
    }
    auto alive = m_alive;
    switch (q.info_class)
    {
        // The four times and the attributes, kept in the header's fs part; a last write time set stands until the bytes
        // are written again, the object keeping its own for S3. 0 leaves a field, -1 (stop updating it) does too.
        case fi_basic:
        {
            if (q.buffer.size() < 36)
            {
                r(status::info_length_mismatch, {});
                return;
            }
            // Each time kept as it came, a FILETIME (1601 and 1970 are times, and so is one past 2262); 0 leaves it,
            // -1 stops its updates and -2 resumes them (MS-FSCC 2.4.7), both leaving it here, as does any other
            // negative one.
            fs::time_set t;
            const auto take = [&t](uint64_t v, uint8_t bit)
            {
                if (v != 0 && v <= static_cast<uint64_t>(INT64_MAX))
                    t.with(bit, static_cast<int64_t>(v));
            };
            take(le64(q.buffer, 0), fs::time_created);
            take(le64(q.buffer, 8), fs::time_accessed);
            take(le64(q.buffer, 16), fs::time_written);
            // -1 stops the handle's writes moving its last write time, a time set does too, -2 lets them again.
            const uint64_t raw_written = le64(q.buffer, 16);
            if (raw_written == ~uint64_t{0} || t.has(fs::time_written))
                o->write_time_fixed = true;
            else if (raw_written == ~uint64_t{1})
                o->write_time_fixed = false;

            take(le64(q.buffer, 24), fs::time_changed);
            const uint32_t attrs = le32(q.buffer, 32);
            // A folder is never temporary, nor a file a folder (MS-FSA 2.1.5.14.2).
            if ((o->directory && (attrs & attr_temporary)) || (!o->directory && (attrs & attr_directory)))
            {
                r(status::invalid_parameter, {});
                return;
            }
            const fs::share* sh = share_of(*o);
            // A folder's are kept as a file's, on its marker (its listing's time is the marker's); a folder without one
            // shows them on the open that set them (smbtorture smb2.getinfo.complex, robocopy /DCOPY:T).
            if (!sh || (!t.set && !attrs))
            {
                r(sh ? status::success : status::file_closed, sh ? build_set_info() : std::string{});
                return;
            }
            if (!o->writable && !(o->access & 0x100))
            {
                r(status::access_denied, {});
                return;
            }
            const auto basics = [this, alive, vid, t, attrs, r](fs::fs_err e)
            {
                if (!*alive)
                    return;
                // A file not committed yet (made by this open) takes them at its commit's next change; the client
                // hears success, as for the times the object keeps itself.
                if (e != fs::fs_err::ok && e != fs::fs_err::not_found)
                {
                    r(status_of(e), {});
                    return;
                }
                if (open* p = open_of(vid))
                {
                    if (t.has(fs::time_created))
                        p->n.created_ft = t.created_ft;
                    if (t.has(fs::time_accessed))
                        p->n.accessed_ft = t.accessed_ft;
                    if (t.has(fs::time_changed))
                        p->n.changed_ft = t.changed_ft;
                    p->n.times_set |= static_cast<uint8_t>(t.set & ~fs::time_written);
                    // The file's modify time from now on, as every protocol shows it (x-amz-meta-mtime).
                    if (t.has(fs::time_written))
                        p->n.mtime_ms = fs::ms_of_filetime_floor(t.written_ft, &p->n.mtime_sub_ns);
                    if (attrs)
                    {
                        p->n.has_attrs = true;
                        p->n.attrs = attrs;
                    }
                }
                r(status::success, build_set_info());
            };
            const fs::share share = *sh;
            const std::string key = o->key;
            const fs::who who = who_of(*o);
            // Times and the write time with no attributes: one change of the header. Attributes keep their own,
            // which the audit tells of.
            if (t.has(fs::time_written) && !attrs)
            {
                m_store.set_times(who, share, key, t, [alive, basics](fs::fs_err e)
                {
                    if (*alive)
                        basics(e);
                });
                return;
            }
            m_store.set_basics(who, share, key, t.basics(), attrs != 0, attrs,
                               [this, alive, share, key, who, t, basics](fs::fs_err e)
            {
                if (!*alive)
                    return;
                if (!t.has(fs::time_written) || (e != fs::fs_err::ok && e != fs::fs_err::not_found))
                {
                    basics(e);
                    return;
                }
                m_store.set_written(who, share, key, t.written_ft, 0, [basics, e](fs::fs_err e2)
                {
                    basics(e2 == fs::fs_err::ok || e2 == fs::fs_err::not_found ? e : e2);
                });
            });
            return;
        }
        // Extended attributes set (an empty value removes one), one after another.
        case fi_full_ea:
        {
            auto eas = std::make_shared<std::vector<std::pair<std::string, std::string>>>();
            const fs::share* sh = share_of(*o);
            if (!parse_full_ea_list(q.buffer, *eas))
            {
                r(status::invalid_parameter, {});
                return;
            }
            if (!sh || o->directory || !o->writable)
            {
                r(sh ? status::access_denied : status::file_closed, {});
                return;
            }
            const fs::who who = who_of(*o);
            const fs::share share = *sh;
            const std::string key = o->key;
            auto next = std::make_shared<std::function<void()>>();
            std::weak_ptr<std::function<void()>> wnext = next;
            *next = [this, alive, eas, who, share, key, r, wnext]()
            {
                auto self = wnext.lock();
                if (eas->empty())
                {
                    r(status::success, build_set_info());
                    return;
                }
                auto [name, value] = std::move(eas->back());
                eas->pop_back();
                // Its header's sync the group's, which the client's FLUSH waits for (names_until_flush).
                if (m_store.names_until_flush())
                    m_names_unsynced = true;
                m_store.set_xattr(who, share, key, std::move(name), std::move(value), [alive, r, self, this](fs::fs_err e)
                {
                    if (!*alive)
                        return;
                    if (e != fs::fs_err::ok)
                    {
                        r(e == fs::fs_err::too_large ? status::ea_too_large : status_of(e), {});
                        return;
                    }
                    if (self)
                        (*self)();
                });
            };
            (*next)();
            return;
        }
        case fi_position:
            if (q.buffer.size() < 8)
            {
                r(status::info_length_mismatch, {});
                return;
            }
            o->position = le64(q.buffer, 0);
            r(status::success, build_set_info());
            return;
        case fi_allocation:
        {
            // Kept as the open's reservation, which its queries answer (no space is held); it breaks what other
            // clients cache as a change of size does (MS-FSA 2.1.4.12; smbtorture smb2.oplock.batch12), moves the
            // file's change time, and one below the file's size cuts the file to it (MS-FSA 2.1.5.14.1).
            if (q.buffer.size() < 8 || !o->writable || o->directory)
            {
                r(status::success, build_set_info());
                return;
            }
            const uint64_t alloc = le64(q.buffer, 0);
            o->allocation = (alloc + 4095) & ~uint64_t{4095};
            staged(vid, [this, alive, vid, alloc, r](uint32_t st)
            {
                if (!*alive)
                    return;
                open* p = open_of(vid);
                if (st != status::success || !p)
                {
                    r(p ? st : status::file_closed, {});
                    return;
                }
                if (p->handle)
                    p->handle->changed(fs::break_cause::setinfo);
                if (alloc >= p->staging->size())
                {
                    p->staging->attr_changed();
                    took_write_time(*p);
                    r(status::success, build_set_info());
                    return;
                }
                p->dirty = true;
                hold_write_time(*p);
                p->staging->truncate(alloc, [this, alive, vid, r](fs::fs_err e)
                {
                    if (!*alive)
                        return;
                    if (open* o2 = e == fs::fs_err::ok ? open_of(vid) : nullptr)
                        wrote_through(*o2);
                    r(e == fs::fs_err::ok ? status::success : status::disk_full,
                      e == fs::fs_err::ok ? build_set_info() : std::string{});
                });
            });
            return;
        }
        case fi_end_of_file:
        {
            if (q.buffer.size() < 8 || !o->writable || o->directory)
            {
                r(q.buffer.size() < 8 ? status::info_length_mismatch : status::access_denied, {});
                return;
            }
            const uint64_t size = static_cast<uint64_t>(le32(q.buffer, 0)) | static_cast<uint64_t>(le32(q.buffer, 4)) << 32;
            if (size > m_store.max_file_bytes())
            {
                r(status::file_too_large, {});
                return;
            }
            staged(vid, [this, alive, vid, size, r](uint32_t st)
            {
                if (!*alive)
                    return;
                open* p = open_of(vid);
                if (st != status::success || !p)
                {
                    r(p ? st : status::file_closed, {});
                    return;
                }
                p->dirty = true;
                hold_write_time(*p);
                if (p->handle)
                    p->handle->changed(fs::break_cause::setinfo);
                p->staging->truncate(size, [this, alive, vid, r](fs::fs_err e)
                {
                    if (!*alive)
                        return;
                    if (open* o = e == fs::fs_err::ok ? open_of(vid) : nullptr)
                    {
                        wrote_through(*o);
                        // The folder's directory leases are broken now, as Windows breaks them at the SET_INFO, not
                        // when the commit comes (smbtorture smb2.dirlease.seteof): the commit breaks none again.
                        if (const fs::share* sh = share_of(*o); sh && o->staging)
                        {
                            m_store.folder_changed(who_of(*o), *sh, o->key, fs::break_cause::setinfo);
                            o->staging->folder_told();
                        }
                    }
                    r(e == fs::fs_err::ok ? status::success
                          : e == fs::fs_err::too_large ? status::file_too_large : status::disk_full,
                          e == fs::fs_err::ok ? build_set_info() : std::string{});
                });
            });
            return;
        }
        case fi_disposition:
        case fi_disposition_ex:
        {
            if (q.buffer.empty())
            {
                r(status::info_length_mismatch, {});
                return;
            }
            const uint8_t flags = q.info_class == fi_disposition ? (q.buffer[0] != 0 ? 1 : 0) : static_cast<uint8_t>(q.buffer[0]);
            const bool del = flags & 1;
            // FILE_DISPOSITION_POSIX_SEMANTICS (MS-FSCC 2.4.11.2): the name goes now, its opens read on.
            const bool posix = q.info_class == fi_disposition_ex && (flags & 2);
            if (del && !o->writable)
            {
                r(status::access_denied, {});
                return;
            }
            // Nor is a read-only file marked for it (MS-FSA 2.1.5.14.3).
            if (del && !o->directory && (basics_of(o->n).attributes & attr_readonly))
            {
                r(status::cannot_delete, {});
                return;
            }
            if (del && posix && !o->directory)
            {
                const fs::share* sh = share_of(*o);
                if (!sh)
                {
                    r(status::file_closed, {});
                    return;
                }
                o->delete_on_close = false;
                // Nothing this open writes is to make the file again at its close.
                o->dirty = false;
                m_store.remove(who_of(*o), *sh, o->key, false, [this, alive, r](fs::fs_err e)
                {
                    if (*alive)
                        r(e == fs::fs_err::ok ? status::success : status_of(e),
                          e == fs::fs_err::ok ? build_set_info() : std::string{});
                });
                return;
            }
            if (!del || !o->directory)
            {
                o->delete_on_close = del;
                // The file is delete-pending at once: an open of it from now on is refused (MS-FSA 2.1.5.14.3).
                if (o->handle && !o->directory)
                {
                    o->handle->set_delete_pending(del, [this, alive, r](fs::fs_err)
                    {
                        if (*alive)
                            r(status::success, build_set_info());
                    });
                    return;
                }
                r(status::success, build_set_info());
                return;
            }
            // A folder is removed on close only empty, which is said now as Windows says it.
            const fs::share* sh = share_of(*o);
            if (!sh)
            {
                r(status::file_closed, {});
                return;
            }
            m_store.list(who_of(*o), *sh, o->key, {}, 1, [this, alive, vid, r](fs::fs_err e, std::vector<fs::entry> page,
                                                                            std::string next)
            {
                if (!*alive)
                    return;
                open* p = open_of(vid);
                if (!p || e != fs::fs_err::ok)
                {
                    r(p ? status_of(e) : status::file_closed, {});
                    return;
                }
                // A page the store gave empty with more behind it (its folder's own marker left out) is not empty.
                if (!page.empty() || !next.empty())
                {
                    r(status::directory_not_empty, {});
                    return;
                }
                p->delete_on_close = true;
                r(status::success, build_set_info());
            });
            return;
        }
        case fi_rename:
        {
            // ReplaceIfExists, seven reserved bytes, RootDirectory, FileNameLength, FileName from the share's root.
            if (q.buffer.size() < 20)
            {
                r(status::info_length_mismatch, {});
                return;
            }
            const bool replace = q.buffer[0] != 0;
            const uint32_t len = le32(q.buffer, 16);
            std::string name;
            if (len > q.buffer.size() - 20 || len % 2 || !unicode::from_utf16le(q.buffer.substr(20, len), name))
            {
                r(status::object_name_invalid, {});
                return;
            }
            while (!name.empty() && name.front() == '\\')
                name.erase(0, 1);
            // The open must have been granted DELETE, whatever the store would let its user do (audit S7).
            if (!o->writable || !(o->access & (access_delete | access_generic_all | access_maximum)))
            {
                r(status::access_denied, {});
                return;
            }
            const fs::share* sh = share_of(*o);
            if (!sh)
            {
                r(status::file_closed, {});
                return;
            }
            std::string to, path;
            if (fs::fs_err e = o->posix ? posix_path(name, path) : fs::windows_path(name, path);
                e != fs::fs_err::ok || (e = fs::path_to_key(path, '/', sh->prefix, o->directory, to)) != fs::fs_err::ok)
            {
                r(status_of(e), {});
                return;
            }
            // A folder's rename moves every key under it, which the backing does key by key; it has nothing to commit.
            const fs::share share = *sh;
            // A folder's rename waits for the handles clients cache under it, with no interim answer meanwhile, asked
            // again, under its async id, each time a lease changes.
            auto attempt = std::make_shared<std::function<void(uint64_t)>>();
            std::weak_ptr<std::function<void(uint64_t)>> again = attempt;
            *attempt = [this, alive, w, h, vid, share, to, replace, r, again](uint64_t aid)
            {
                const auto answer = [this, aid, r](uint32_t st, std::string body)
                {
                    if (aid)
                        complete(aid, st, std::move(body));
                    else
                        r(st, std::move(body));
                };
                open* p = open_of(vid);
                if (!p)
                {
                    answer(status::file_closed, {});
                    return;
                }
                const std::string from_key = p->key;
                const uint32_t from_tree = p->tree;
                const auto moved = [this, alive, w, h, vid, to, r, answer, aid, from_key, from_tree,
                                    keep = again.lock()](fs::fs_err e)
                {
                    if (!*alive)
                        return;
                    if (e == fs::fs_err::breaking)
                    {
                        if (aid)
                        {
                            if (const auto q = m_pending.find(aid); q != m_pending.end())
                            {
                                q->second.trying = false;
                                if (q->second.again)
                                    retry_locks();
                            }
                            return;
                        }
                        // It waits for the break with no interim answer, as Windows' rename does (smbtorture
                        // smb2.compound_async.rename_*): its answer, and a compound's rest, go once it is made.
                        const uint64_t id = m_next_async++;
                        waiting wt;
                        wt.req = h;
                        wt.sealed = w->sealed;
                        wt.channel = w->channel;
                        wt.retry = keep;
                        wt.answer_now = [r](uint32_t st, std::string body) { r(st, std::move(body)); };
                        m_pending.emplace(id, std::move(wt));
                        return;
                    }
                    // Committed before the move, so the next write stages from the new name.
                    if (open* x = open_of(vid); x && e == fs::fs_err::ok)
                    {
                        x->key = to;
                        x->renamed = !x->directory;
                        x->staging.reset();
                        if (x->handle)
                            x->handle->renamed(to);
                        // The file's other opens of this connection name it by its new name too, as Windows has
                        // every handle follow a rename: a writer whose close comes after it (Linux closes late)
                        // commits there, its staging moved with the file (storage_staging::rekey).
                        if (!x->directory)
                            for (auto& [ovid, other] : m_opens)
                                if (ovid != vid && !other.directory && other.tree == from_tree && other.key == from_key &&
                                    other.stream.empty())
                                {
                                    other.key = to;
                                    other.renamed = true;
                                    if (other.handle)
                                        other.handle->renamed(to);
                                }
                    }
                    answer(status_of(e), e == fs::fs_err::ok ? build_set_info() : std::string{});
                };
                // A file's other leases give up their handles first (the renamer's own lease is never broken), told
                // as the rename is taken, before its commit (smbtorture smb2.lease.rename_wait copies the break as
                // its next CREATE is answered); then the file is committed and moved, so the next write stages from
                // the new name. A folder's rename breaks nothing, refused while a file under it is open.
                const auto move = [this, alive, vid, share, to, replace, moved, answer](fs::fs_err e)
                {
                    if (!*alive)
                        return;
                    if (e != fs::fs_err::ok || !open_of(vid))
                    {
                        moved(open_of(vid) ? e : fs::fs_err::stale);
                        return;
                    }
                    if (m_store.names_until_flush())
                        m_names_unsynced = true;
                    commit(vid, [this, alive, vid, share, to, replace, moved, answer](uint32_t st)
                    {
                        if (!*alive)
                            return;
                        open* q = open_of(vid);
                        if (st != status::success || !q)
                        {
                            answer(q ? st : status::file_closed, {});
                            return;
                        }
                        m_store.move(who_of(*q), share, q->key, to, replace, moved);
                    });
                };
                if (!p->directory && p->handle)
                    p->handle->renaming_onto(replace ? to : std::string(), move);
                else
                    move(fs::fs_err::ok);
            };
            (*attempt)(0);
            return;
        }
        default:
            r(status::invalid_info_class, {});
            return;
    }
}

void connection::do_ioctl(open* o, std::string_view msg, reply r)
{
    ioctl_req q;
    if (!parse_ioctl(msg, q))
    {
        r(status::invalid_parameter, {});
        return;
    }
    if (q.ctl_code == fsctl_pipe_transceive)
    {
        if (!o || !o->pipe)
        {
            r(o ? status::invalid_device_request : status::file_closed, {});
            return;
        }
        std::string a = o->pipe->answer(q.input);
        if (a.empty())
        {
            r(status::pipe_disconnected, {});
            return;
        }
        // What does not fit the client's output buffer it reads after, as MS-SMB2 3.3.5.15.1 lets it.
        const size_t n = std::min<size_t>(q.max_output, a.size());
        o->pipe_out = a.substr(n);
        a.resize(n);
        r(o->pipe_out.empty() ? status::success : status::buffer_overflow, build_ioctl(q.ctl_code, o->id, a));
        return;
    }
    if (q.ctl_code == fsctl_validate_negotiate_info)
    {
        // Capabilities, Guid, SecurityMode, DialectCount and the dialects, as the client sent them in NEGOTIATE.
        if (q.input.size() < 24)
        {
            r(status::invalid_parameter, {});
            return;
        }
        const uint32_t caps = le32(q.input, 0);
        const uint16_t mode = le16(q.input, 20);
        const uint16_t n = le16(q.input, 22);
        std::vector<uint16_t> dialects;
        for (size_t i = 0; i < n && 24 + 2 * i + 1 < q.input.size(); ++i)
            dialects.push_back(le16(q.input, 24 + 2 * i));
        // A difference is a man in the middle, and the connection ends unanswered (MS-SMB2 3.3.5.15.12, R12-H8).
        if (caps != m_offer.capabilities || mode != m_offer.security_mode || dialects != m_offer.dialects ||
            std::memcmp(q.input.data() + 4, m_offer.client_guid.data(), 16) != 0)
        {
            end();
            r(status::access_denied, {});
            return;
        }
        std::string out;
        put32(out, m_capabilities);
        out.append(reinterpret_cast<const char*>(m_cfg.guid.data()), 16);
        put16(out, m_security_mode);
        put16(out, m_dialect);
        r(status::success, build_ioctl(q.ctl_code, q.id, out));
        return;
    }
    if (q.ctl_code == fsctl_srv_request_resume_key)
    {
        // A key naming this open, which a COPYCHUNK on another gives as its source (MS-SMB2 3.3.5.15.5).
        if (!o || o->pipe || o->directory)
        {
            r(o ? status::invalid_device_request : status::file_closed, {});
            return;
        }
        if (q.max_output < 32)
        {
            r(status::invalid_parameter, {});
            return;
        }
        if (o->resume_key.empty())
        {
            o->resume_key.resize(8);
            for (int i = 0; i < 8; ++i)
                o->resume_key[static_cast<size_t>(i)] = static_cast<char>(o->id.volatile_id >> (8 * i));
            o->resume_key += random_bytes(16);
        }
        // ResumeKey, ContextLength 0, and the four reserved bytes of Context.
        std::string out = o->resume_key;
        put32(out, 0);
        put32(out, 0);
        r(status::success, build_ioctl(q.ctl_code, q.id, out));
        return;
    }
    if (q.ctl_code == fsctl_srv_copychunk || q.ctl_code == fsctl_srv_copychunk_write)
    {
        do_copychunk(o, q, std::move(r));
        return;
    }
    if (q.ctl_code == fsctl_duplicate_extents || q.ctl_code == fsctl_duplicate_extents_ex)
    {
        do_duplicate_extents(o, q, std::move(r));
        return;
    }
    // Resilient (MS-SMB2 3.3.5.15.9): the open is kept through a lost connection for the time asked (at most five
    // minutes), as a durable one is, whatever it caches; a reconnect takes it back by its file id (DHnC).
    if (q.ctl_code == fsctl_lmr_request_resiliency)
    {
        if (!o || o->pipe || o->directory)
        {
            r(o ? status::invalid_parameter : status::file_closed, {});
            return;
        }
        if (q.input.size() < 8)
        {
            r(status::invalid_parameter, {});
            return;
        }
        if (!m_cfg.durable)
        {
            r(status::not_supported, {});
            return;
        }
        const uint32_t ms = le32(q.input, 0);
        if (ms > 300000)
        {
            r(status::invalid_parameter, {});
            return;
        }
        o->durable = true;
        o->resilient = true;
        o->durable_ms = ms ? ms : 60000;
        o->create_guid.clear();
        r(status::success, build_ioctl(q.ctl_code, q.id, {}));
        return;
    }
    if (do_file_control(o, q, r))
        return;
    // Multichannel: the addresses a client may open its other channels to (MS-SMB2 3.3.5.15.11).
    if (q.ctl_code == fsctl_query_network_interface_info)
    {
        // It names no file: a FileId other than all ones is INVALID_PARAMETER (MS-SMB2 3.3.5.15.11, smbtorture
        // smb2.ioctl.bug14788.NETWORK_INTERFACE).
        if (q.id != file_id{~uint64_t{0}, ~uint64_t{0}})
        {
            r(status::invalid_parameter, {});
            return;
        }
        if (!m_cfg.sessions)
        {
            r(status::not_supported, {});
            return;
        }
        const std::string out = network_interface_info(m_cfg.bound);
        if (out.empty())
        {
            r(status::not_supported, {});
            return;
        }
        if (out.size() > q.max_output)
        {
            r(status::buffer_too_small, {});
            return;
        }
        r(status::success, build_ioctl(q.ctl_code, q.id, out));
        return;
    }
    // DFS (MS-DFSC): a share of a cluster's node is a root whose targets are the share on every node, this one first.
    if (q.ctl_code == fsctl_dfs_get_referrals && !m_cfg.dfs_targets.empty())
    {
        uint16_t level = 0;
        std::string path;
        if (!parse_dfs_referral_req(q.input, level, path) || level < 3)
        {
            r(status::invalid_parameter, {});
            return;
        }
        // \server\share[\path]: the share's root answers for all of it; a domain's referral (\domain) is none here.
        std::vector<std::string_view> parts;
        for (size_t at = 0; at < path.size();)
        {
            const size_t bs = std::min(path.find('\\', at), path.size());
            if (bs > at)
                parts.push_back(std::string_view(path).substr(at, bs - at));
            at = bs + 1;
        }
        if (parts.size() < 2)
        {
            r(status::not_found, {});
            return;
        }
        // This node first, by the name the client reached it by (an address, a name without --domain), which it can
        // reach again; then the other nodes.
        std::vector<std::string> targets;
        for (size_t i = 0; i < m_cfg.dfs_targets.size(); ++i)
            targets.push_back("\\" + (i == 0 ? std::string(parts[0]) : m_cfg.dfs_targets[i]) + "\\" + std::string(parts[1]));
        const std::string consumed = "\\" + std::string(parts[0]) + "\\" + std::string(parts[1]);
        const std::string out = build_dfs_referral(consumed, targets, 300);
        if (out.size() > q.max_output)
        {
            r(status::buffer_overflow, {});
            return;
        }
        r(status::success, build_ioctl(q.ctl_code, q.id, out));
        return;
    }
    // No DFS otherwise, which a client is told as MS-SMB2 3.3.5.15.2 has it; no offloaded copy (ODX: a token's read
    // and write), which a client then copies with COPYCHUNK or itself; no other control.
    r(q.ctl_code == fsctl_dfs_get_referrals ? status::fs_driver_required : status::not_supported, {});
}

bool connection::do_file_control(open* o, const ioctl_req& q, reply r)
{
    switch (q.ctl_code)
    {
        case fsctl_srv_enumerate_snapshots: case fsctl_set_sparse: case fsctl_set_zero_data:
        case fsctl_query_allocated_ranges: case fsctl_get_reparse_point: case fsctl_set_reparse_point:
        case fsctl_delete_reparse_point: case fsctl_create_or_get_object_id:
        case fsctl_get_object_id: case fsctl_get_compression: case fsctl_set_compression: case fsctl_file_level_trim:
            break;
        default:
            return false;
    }
    if (!o || o->pipe)
    {
        r(o ? status::invalid_device_request : status::file_closed, {});
        return true;
    }
    const fs::share* sh = share_of(*o);
    if (!sh)
    {
        r(status::file_closed, {});
        return true;
    }
    const uint64_t vid = o->id.volatile_id;
    auto alive = m_alive;
    const auto changes = [&]() -> bool
    {
        if (o->at_ms)
        {
            r(status::media_write_protected, {});
            return false;
        }
        if (!o->writable && !(o->access & 0x100))
        {
            r(status::access_denied, {});
            return false;
        }
        return true;
    };
    switch (q.ctl_code)
    {
        // MS-SMB2 3.3.5.15.1: the times the share can be opened at (fs_versions::snapshots), newest first, each a
        // "@GMT-..." name in UTF-16, the list ended by an empty one; only the counts when it does not fit the answer.
        case fsctl_srv_enumerate_snapshots:
        {
            if (q.max_output < 16)
            {
                r(status::invalid_parameter, {});
                return true;
            }
            const uint32_t room = q.max_output;
            auto answer = [this, alive, q, room, r](fs::fs_err e, std::vector<int64_t> times)
            {
                if (!*alive)
                    return;
                if (e == fs::fs_err::access)
                {
                    r(status::access_denied, {});
                    return;
                }
                // A share that keeps no versions has none to offer, which is no error.
                if (e != fs::fs_err::ok)
                    times.clear();
                std::string names;
                for (const int64_t t : times)
                {
                    for (const char c : fs::gmt_token(t))
                    {
                        names.push_back(c);
                        names.push_back('\0');
                    }
                    names.append(2, '\0');
                }
                names.append(2, '\0');
                const bool fits = 12 + names.size() <= room;
                std::string out;
                put32(out, static_cast<uint32_t>(times.size()));
                put32(out, fits ? static_cast<uint32_t>(times.size()) : 0);
                put32(out, static_cast<uint32_t>(names.size()));
                if (fits)
                    out += names;
                else
                    out.append(4, '\0');
                r(status::success, build_ioctl(q.ctl_code, q.id, out));
            };
            // A file's handle: the times of its own versions (Previous Versions of one file); a folder's: the share's.
            // The share's named snapshots since the file's first version are moments of the file too.
            if (!o->directory)
                m_store.versions(who_of(*o), *sh, o->key,
                                 [answer, named = m_store.named_snapshots(*sh)](fs::fs_err e, std::vector<fs::version_entry> vs) mutable
                {
                    std::vector<int64_t> times;
                    int64_t first = INT64_MAX;
                    for (const fs::version_entry& v : vs)
                        if (!v.deleted)
                        {
                            times.push_back(fs::gmt_second_of(v.mtime_ms));
                            first = std::min(first, v.mtime_ms);
                        }
                    for (const int64_t at : named)
                        if (at >= first)
                            times.push_back(at);
                    std::sort(times.begin(), times.end(), std::greater<>());
                    times.erase(std::unique(times.begin(), times.end()), times.end());
                    if (times.size() > 128)
                        times.resize(128);
                    answer(e, std::move(times));
                });
            else
                m_store.snapshots(who_of(*o), *sh, 128, std::move(answer));
            return true;
        }
        // A file marked sparse or not: kept as its FILE_ATTRIBUTE_SPARSE_FILE; its bytes are what they were either way.
        case fsctl_set_sparse:
        {
            if (o->directory)
            {
                r(status::invalid_parameter, {});
                return true;
            }
            // FILE_WRITE_DATA, FILE_APPEND_DATA or FILE_WRITE_ATTRIBUTES (MS-FSA 2.1.5.10.33): writing EAs alone is
            // not enough (smbtorture smb2.ioctl.sparse_perms).
            if (!(o->access & (access_writes_data | 0x00000100u)))
            {
                r(status::access_denied, {});
                return true;
            }
            if (!changes())
                return true;
            const bool on = q.input.empty() || q.input[0] != 0;
            constexpr uint32_t sparse = 0x200;
            uint32_t attrs = (o->n.has_attrs ? o->n.attrs : attr_archive) & ~uint32_t{attr_directory};
            attrs = on ? attrs | sparse : attrs & ~sparse;
            if (!attrs)
                attrs = 0x80;
            m_store.set_basics(who_of(*o), *sh, o->key, {}, true, attrs,
                               [this, alive, vid, attrs, q, r](fs::fs_err e)
            {
                if (!*alive)
                    return;
                if (e != fs::fs_err::ok && e != fs::fs_err::not_found)
                {
                    r(status_of(e), {});
                    return;
                }
                if (open* p = open_of(vid))
                {
                    p->n.has_attrs = true;
                    p->n.attrs = attrs;
                }
                r(status::success, build_ioctl(q.ctl_code, q.id, {}));
            });
            return true;
        }
        // FILE_ZERO_DATA_INFORMATION: zeros written over [FileOffset, BeyondFinalZero) where the file has bytes; the
        // file never grows by it.
        case fsctl_set_zero_data:
        {
            if (q.input.size() < 16 || o->directory)
            {
                r(status::invalid_parameter, {});
                return true;
            }
            const uint64_t off = le64(q.input, 0), end = le64(q.input, 8);
            if (off > end)
            {
                r(status::invalid_parameter, {});
                return true;
            }
            // FILE_WRITE_DATA itself: appending, attributes or EAs alone may not zero bytes (MS-FSA 2.1.5.10.36,
            // smbtorture smb2.ioctl.sparse_perms).
            if (o->at_ms || !o->writable ||
                !(o->access & (0x00000002 | 0x40000000 | access_generic_all | access_maximum)))
            {
                r(o->at_ms ? status::media_write_protected : status::access_denied, {});
                return true;
            }
            staged(vid, [this, alive, vid, off, end, q, r](uint32_t st)
            {
                if (!*alive)
                    return;
                open* p = open_of(vid);
                if (st != status::success || !p)
                {
                    r(p ? st : status::file_closed, {});
                    return;
                }
                const uint64_t stop = std::min(end, p->staging->size());
                if (off >= stop)
                {
                    r(status::success, build_ioctl(q.ctl_code, q.id, {}));
                    return;
                }
                if (p->handle && p->handle->blocked(off, stop - off, true))
                {
                    r(status::file_lock_conflict, {});
                    return;
                }
                const auto answer = [this, alive, q, r](fs::fs_err e)
                {
                    if (!*alive)
                        return;
                    r(e == fs::fs_err::ok ? status::success : status_of(e),
                      e == fs::fs_err::ok ? build_ioctl(q.ctl_code, q.id, {}) : std::string{});
                };
                // A hole where the file can hold one (PUNCH_HOLE in the staging), zeros written where it cannot.
                p->dirty = true;
                ++p->writes;
                p->last_write_ms = m_now() / 10000;
                if (p->handle)
                    p->handle->written();
                p->staging->zero(off, stop - off, [this, alive, vid, off, stop, answer](fs::fs_err e)
                {
                    if (!*alive)
                        return;
                    if (e == fs::fs_err::not_supported)
                        zero_range(vid, off, stop, answer);
                    else
                        answer(e);
                });
            });
            return true;
        }
        // Every byte of a file is stored: the one range asked for, within its size, is all allocated.
        case fsctl_query_allocated_ranges:
        {
            if (q.input.size() < 16 || o->directory)
            {
                r(status::invalid_parameter, {});
                return true;
            }
            // FILE_READ_DATA (MS-FSA 2.1.5.10.22): where a file's data lies is read of it (smbtorture
            // smb2.ioctl.sparse_perms).
            if (!(o->access & (0x00000001 | access_generic_read | access_generic_all | access_maximum)))
            {
                r(status::access_denied, {});
                return true;
            }
            const uint64_t off = le64(q.input, 0), len = le64(q.input, 8);
            if (off > static_cast<uint64_t>(INT64_MAX) || len > static_cast<uint64_t>(INT64_MAX) - off)
            {
                r(status::invalid_parameter, {});
                return true;
            }
            const uint64_t size = o->staging ? o->staging->size() : o->n.size;
            const uint64_t stop = std::min(off + len, size);
            // The file's data ranges by SEEK_DATA/SEEK_HOLE (the staging's, else the object's); all of it where they
            // cannot be told. As many as fit, BUFFER_OVERFLOW when not all did (MS-FSCC 2.3.39).
            const uint32_t room = q.max_output;
            auto answer = [this, alive, q, off, stop, room, r](fs::fs_err e, std::vector<std::pair<uint64_t, uint64_t>> v)
            {
                if (!*alive)
                    return;
                if (e != fs::fs_err::ok)
                {
                    v.clear();
                    if (off < stop)
                        v.emplace_back(off, stop - off);
                }
                std::string out;
                size_t n = 0;
                for (; n < v.size() && out.size() + 16 <= room; ++n)
                {
                    put64(out, v[n].first);
                    put64(out, v[n].second);
                }
                if (n < v.size() && n == 0)
                {
                    r(status::buffer_too_small, {});
                    return;
                }
                r(n < v.size() ? status::buffer_overflow : status::success, build_ioctl(q.ctl_code, q.id, out));
            };
            // A file that is not sparse is allocated over all of it (MS-FSA 2.1.5.10.22), whatever holes its bytes have
            // here: smbtorture smb2.ioctl.sparse_hole_dealloc, a file made sparse and then not.
            if (off < stop && !(o->n.has_attrs && (o->n.attrs & 0x200)))
                answer(fs::fs_err::ok, {{off, stop - off}});
            else if (off >= stop)
                answer(fs::fs_err::ok, {});
            else if (o->staging)
                o->staging->allocated(off, stop - off, std::move(answer));
            else if (o->version_id.empty() && o->stream.empty())
                m_store.allocated(who_of(*o), *sh, o->key, off, stop - off, std::move(answer));
            else
                answer(fs::fs_err::not_supported, {});
            return true;
        }
        case fsctl_get_reparse_point:
        {
            if (o->n.link.empty())
            {
                r(status::not_a_reparse_point, {});
                return true;
            }
            bool rel = false;
            std::string wide;
            const std::string d = symlink_data(o->n.link, rel, wide);
            std::string out;
            put32(out, reparse_tag_symlink);
            put16(out, static_cast<uint16_t>(d.size()));
            put16(out, 0);
            out += d;
            if (out.size() > q.max_output)
            {
                r(status::buffer_too_small, {});
                return true;
            }
            r(status::success, build_ioctl(q.ctl_code, q.id, out));
            return true;
        }
        // A symbolic link made or taken back (the link is the header's; the server never follows one, a client does).
        case fsctl_set_reparse_point:
        case fsctl_delete_reparse_point:
        {
            if (o->directory || !changes())
            {
                if (o->directory)
                    r(status::not_supported, {});
                return true;
            }
            std::string target;
            if (q.ctl_code == fsctl_set_reparse_point && (target = link_of_reparse(q.input)).empty())
            {
                r(status::io_reparse_tag_invalid, {});
                return true;
            }
            if (q.ctl_code == fsctl_delete_reparse_point && o->n.link.empty())
            {
                r(status::not_a_reparse_point, {});
                return true;
            }
            const auto send = [this, alive, vid, target, q, r, sh = *sh]()
            {
                open* p = open_of(vid);
                if (!p)
                {
                    r(status::file_closed, {});
                    return;
                }
                m_store.set_link(who_of(*p), sh, p->key, target, [this, alive, vid, target, q, r](fs::fs_err e)
                {
                    if (!*alive)
                        return;
                    if (e == fs::fs_err::ok)
                        if (open* x = open_of(vid))
                            x->n.link = target;
                    r(e == fs::fs_err::ok ? status::success : status_of(e),
                      e == fs::fs_err::ok ? build_ioctl(q.ctl_code, q.id, {}) : std::string{});
                });
            };
            // A file this open made is committed first, so its object is there to carry the link.
            commit(vid, [alive, send, r](uint32_t st)
            {
                if (!*alive)
                    return;
                if (st != status::success)
                    r(st, {});
                else
                    send();
            });
            return true;
        }
        // FILE_OBJECTID_BUFFER: the file's ID with the share's beside it as its object ID (which the file keeps across
        // renames as its ID does), the server's GUID as the volume it was born on.
        case fsctl_create_or_get_object_id:
        case fsctl_get_object_id:
        {
            if (q.max_output < 64)
            {
                r(status::buffer_too_small, {});
                return true;
            }
            const uint64_t fid = o->n.file_id ? o->n.file_id : fs::default_file_id(sh->bucket, o->key);
            std::string out;
            put64(out, fid);
            put64(out, fs::default_file_id(sh->bucket, sh->prefix));
            out.append(reinterpret_cast<const char*>(m_cfg.guid.data()), 16);
            out.append(out.substr(0, 16));
            out.append(16, '\0');
            r(status::success, build_ioctl(q.ctl_code, q.id, out));
            return true;
        }
        // The store compresses by its bucket's setting, below what a client sees: a file reads as not compressed, and
        // only that may be set.
        case fsctl_get_compression:
        {
            if (q.max_output < 2)
            {
                r(status::buffer_too_small, {});
                return true;
            }
            std::string out;
            put16(out, 0);
            r(status::success, build_ioctl(q.ctl_code, q.id, out));
            return true;
        }
        case fsctl_set_compression:
        {
            if (q.input.size() < 2)
            {
                r(status::invalid_parameter, {});
                return true;
            }
            if (!changes())
                return true;
            // The volume says it compresses nothing (no FILE_FILE_COMPRESSION): setting none is a success, any other
            // format NOT_SUPPORTED, as Windows answers (smbtorture smb2.ioctl.compress_notsup_set).
            r(le16(q.input, 0) == 0 ? status::success : status::not_supported,
              le16(q.input, 0) == 0 ? build_ioctl(q.ctl_code, q.id, {}) : std::string{});
            return true;
        }
        // FILE_LEVEL_TRIM: what a range holds after it is undefined, so it is left as it is and every range counted.
        case fsctl_file_level_trim:
        {
            if (q.input.size() < 8 || o->directory)
            {
                r(status::invalid_parameter, {});
                return true;
            }
            const uint32_t n = le32(q.input, 4);
            if ((q.input.size() - 8) / 16 < n)
            {
                r(status::invalid_parameter, {});
                return true;
            }
            if (!changes())
                return true;
            if (q.max_output < 4)
            {
                r(status::buffer_too_small, {});
                return true;
            }
            std::string out;
            put32(out, n);
            r(status::success, build_ioctl(q.ctl_code, q.id, out));
            return true;
        }
        default:
            return false;
    }
}

// Zeros over [off, end) of an open's staged bytes, a MiB at a time from one buffer all the writes share.
void connection::zero_range(uint64_t vid, uint64_t off, uint64_t end, std::function<void(fs::fs_err)> done)
{
    static const auto zeros = std::make_shared<const std::string>(1u << 20, '\0');
    open* p = open_of(vid);
    if (!p)
    {
        done(fs::fs_err::stale);
        return;
    }
    if (off >= end)
    {
        done(fs::fs_err::ok);
        return;
    }
    const uint64_t n = std::min<uint64_t>(end - off, zeros->size());
    auto alive = m_alive;
    write_staged(*p, vid, off, std::string_view(*zeros).substr(0, n), zeros,
                 [this, alive, vid, off, n, end, done = std::move(done)](fs::fs_err e) mutable
    {
        if (!*alive)
            return;
        if (e != fs::fs_err::ok)
        {
            done(e);
            return;
        }
        zero_range(vid, off + n, end, std::move(done));
    });
}

// MS-SMB2 3.3.5.15.6: a copy within the server, chunk by chunk, from the open a resume key names into this one, through
// the file layer as a READ and a WRITE of them would go -- nothing crosses the wire but the request and its answer.
// Past the bounds below the client is told them, in the answer of an INVALID_PARAMETER, and asks again within them.
void connection::do_duplicate_extents(open* o, const ioctl_req& q, reply r)
{
    // _EX: StructureSize (4) first, then the same fields, then Flags.
    const size_t at = q.ctl_code == fsctl_duplicate_extents_ex ? 8 : 0;
    if (!o || o->pipe || o->directory || q.input.size() < at + 40)
    {
        r(o ? status::invalid_parameter : status::file_closed, {});
        return;
    }
    if (!o->writable)
    {
        r(status::access_denied, {});
        return;
    }
    // The source by its handle, an open of this connection.
    const uint64_t src_vid = le64(q.input, at + 8);
    open* src = open_of(src_vid);
    if (!src || src->pipe || src->directory)
    {
        r(status::invalid_handle, {});
        return;
    }
    if (src->resume_key.empty())
    {
        src->resume_key.resize(8);
        for (int i = 0; i < 8; ++i)
            src->resume_key[static_cast<size_t>(i)] = static_cast<char>(src->id.volatile_id >> (8 * i));
        src->resume_key += random_bytes(16);
    }
    struct state
    {
        uint64_t from, to, left;
        std::string key;
        std::function<void()> next;
    };
    auto st = std::make_shared<state>(state{le64(q.input, at + 16), le64(q.input, at + 24), le64(q.input, at + 32),
                                            src->resume_key, {}});
    const uint64_t dst_vid = o->id.volatile_id;
    const file_id dst_id = q.id;
    const uint32_t ctl = q.ctl_code;
    auto alive = m_alive;
    st->next = [this, alive, weak = std::weak_ptr<state>(st), dst_vid, dst_id, ctl, r]()
    {
        auto s = weak.lock();
        if (!*alive || !s)
            return;
        if (s->left == 0)
        {
            r(status::success, build_ioctl(ctl, dst_id, {}));
            return;
        }
        // The next batch as SRV_COPYCHUNK_WRITE's chunks, a MiB each.
        const uint64_t batch = std::min<uint64_t>(s->left, 16u << 20);
        auto in = std::make_shared<std::string>(s->key);
        uint32_t n = 0;
        std::string chunks;
        for (uint64_t done = 0; done < batch; ++n)
        {
            const uint32_t len = static_cast<uint32_t>(std::min<uint64_t>(batch - done, 1u << 20));
            put64(chunks, s->from + done);
            put64(chunks, s->to + done);
            put32(chunks, len);
            put32(chunks, 0);
            done += len;
        }
        put32(*in, n);
        put32(*in, 0);
        *in += chunks;
        ioctl_req cq;
        cq.ctl_code = fsctl_srv_copychunk_write;
        cq.id = dst_id;
        cq.input = *in;
        cq.max_output = 12;
        open* dst = open_of(dst_vid);
        do_copychunk(dst, cq, [this, alive, s, batch, in, r](uint32_t st2, answer_body body)
        {
            (void)body;
            if (!*alive)
                return;
            if (st2 != status::success)
            {
                r(st2, {});
                return;
            }
            s->from += batch;
            s->to += batch;
            s->left -= batch;
            s->next();
        });
    };
    st->next();
}

void connection::do_copychunk(open* o, const ioctl_req& q, reply r)
{
    constexpr uint32_t max_chunks = 256, max_chunk = 1u << 20, max_total = 16u << 20;
    const auto answer = [ctl = q.ctl_code, id = q.id](uint32_t chunks, uint32_t chunk_bytes, uint32_t total)
    {
        std::string out;
        put32(out, chunks);
        put32(out, chunk_bytes);
        put32(out, total);
        return build_ioctl(ctl, id, out);
    };
    if (!o)
    {
        r(status::file_closed, {});
        return;
    }
    if (o->pipe || o->directory)
    {
        r(status::invalid_device_request, {});
        return;
    }
    // SRV_COPYCHUNK_WRITE needs the target's data writable (FILE_WRITE_DATA or FILE_APPEND_DATA, not an attribute
    // right alone); SRV_COPYCHUNK its data readable too, FILE_READ_DATA itself (3.3.5.15.6, smbtorture
    // smb2.ioctl.copy_chunk_bad_access).
    const bool reads = o->access & (0x00000001 | access_generic_read | access_generic_all | access_maximum);
    if (!o->writable || !(o->access & access_writes_data) || (q.ctl_code == fsctl_srv_copychunk && !reads))
    {
        r(status::access_denied, {});
        return;
    }
    if (q.max_output < 12 || q.input.size() < 32)
    {
        r(status::invalid_parameter, {});
        return;
    }
    struct chunk { uint64_t from, to; uint32_t len; };
    const std::string key(q.input.substr(0, 24));
    const uint32_t count = le32(q.input, 24);
    if (count > max_chunks)
    {
        r(status::invalid_parameter, answer(max_chunks, max_chunk, max_total));
        return;
    }
    if (q.input.size() < 32 + size_t{24} * count)
    {
        r(status::invalid_parameter, {});
        return;
    }
    std::vector<chunk> chunks;
    uint64_t total = 0;
    for (uint32_t i = 0; i < count; ++i)
    {
        const size_t at = 32 + size_t{24} * i;
        chunk c{le64(q.input, at), le64(q.input, at + 8), le32(q.input, at + 16)};
        total += c.len;
        // A chunk of nothing is no chunk (smbtorture smb2.ioctl.copy_chunk_zero_length, as Windows answers).
        if (c.len == 0 || c.len > max_chunk || total > max_total)
        {
            r(status::invalid_parameter, answer(max_chunks, max_chunk, max_total));
            return;
        }
        chunks.push_back(c);
    }
    uint64_t src_vid = 0;
    for (const auto& [vid, x] : m_opens)
        if (!x.resume_key.empty() && x.resume_key == key)
            src_vid = vid;
    open* src = src_vid ? open_of(src_vid) : nullptr;
    if (!src)
    {
        r(status::object_name_not_found, {});
        return;
    }
    // Read from as a READ would be: FILE_READ_DATA or FILE_EXECUTE (smbtorture smb2.ioctl.copy_chunk_bad_access).
    if (!(src->access & access_reads_data))
    {
        r(status::access_denied, {});
        return;
    }
    // Apple's copyfile (kAAPL_SUPPORTS_OSX_COPYFILE): a COPYCHUNK of no chunks from a Mac copies what lies beside
    // the bytes -- the named streams, AFP_AfpInfo among them, and the extended attributes -- which it then need not
    // read and write back itself.
    if (count == 0 && m_aapl)
    {
        const fs::share* sh = share_of(*src);
        if (!sh)
        {
            r(status::file_closed, {});
            return;
        }
        const fs::share share = *sh;
        const fs::who who = who_of(*src);
        const std::string from = src->key, to = o->key;
        auto alive = m_alive;
        m_store.xattrs(who, share, from, [this, alive, who, share, from, to, r, answer](
                                             fs::fs_err, std::vector<std::pair<std::string, std::string>> eas)
        {
            if (!*alive)
                return;
            for (auto& [n, v] : eas)
                m_store.set_xattr(who, share, to, n, v, [](fs::fs_err) {});
            m_store.stream_names(who, share, from, [this, alive, who, share, from, to, r, answer](
                                                       fs::fs_err, std::vector<std::string> names)
            {
                if (!*alive)
                    return;
                for (const std::string& n : names)
                    m_store.read_stream(who, share, from, n, [this, alive, who, share, to, n](fs::fs_err e, std::string data)
                    {
                        if (*alive && e == fs::fs_err::ok)
                            m_store.write_stream(who, share, to, n, std::move(data), false, [](fs::fs_err) {});
                    });
                r(status::success, answer(0, 0, 0));
            });
        });
        return;
    }
    uint64_t src_size = src->staging ? src->staging->size() : src->n.size;
    if (!src->staging && src->handle)
        src->handle->staged_size(src_size);
    // What fails answers with what was written before it, as the client reads (MS-SMB2 3.3.5.15.6.2): a chunk past
    // the source's end ends the copy there with INVALID_VIEW_SIZE once the chunks before it are written, a lock in
    // the way or a target too large before anything is (smbtorture smb2.ioctl.copy_chunk_src_exceed_multi,
    // copy_chunk_src_lock).
    const uint64_t max = m_store.max_file_bytes();
    uint32_t end_status = status::success;
    for (size_t i = 0; i < chunks.size(); ++i)
    {
        const chunk& c = chunks[i];
        if (c.from + c.len > src_size)
        {
            chunks.resize(i);
            end_status = status::invalid_view_size;
            break;
        }
        if (c.to > max || c.len > max - c.to)
        {
            r(status::file_too_large, answer(0, 0, 0));
            return;
        }
        if ((src->handle && src->handle->blocked(c.from, c.len, false)) || (o->handle && o->handle->blocked(c.to, c.len, true)))
        {
            r(status::file_lock_conflict, answer(0, 0, 0));
            return;
        }
    }
    if (chunks.empty() && end_status != status::success)
    {
        r(end_status, answer(0, 0, 0));
        return;
    }
    struct state
    {
        std::vector<chunk> chunks;
        size_t at{0};
        uint32_t total{0};
        bool in_kernel{true};
        // How the copy ends once its chunks are written: a success, or the chunk past the source's end.
        uint32_t end_status{0};
        std::shared_ptr<std::string> buf = std::make_shared<std::string>();
        std::function<void()> step;
    };
    auto st = std::make_shared<state>();
    st->chunks = std::move(chunks);
    st->end_status = end_status;
    const uint64_t dst_vid = o->id.volatile_id;
    auto alive = m_alive;
    // Each chunk read whole from the source, then written to the target; the answer once the last is on it.
    // The step holds the state weakly and every read and write under way strongly, so a copy whose connection went
    // lets go of it with its last callback.
    const auto fail = [r, answer](state& s, uint32_t status_code)
    {
        r(status_code, answer(static_cast<uint32_t>(s.at), 0, s.total));
    };
    st->step = [this, alive, weak = std::weak_ptr<state>(st), src_vid, dst_vid, r, answer, fail]()
    {
        auto st = weak.lock();
        if (!*alive || !st)
            return;
        if (st->at == st->chunks.size())
        {
            r(st->end_status, answer(static_cast<uint32_t>(st->chunks.size()), 0, st->total));
            return;
        }
        open* from = open_of(src_vid);
        if (!from)
        {
            fail(*st, status::file_closed);
            return;
        }
        const chunk c = st->chunks[st->at];
        if (c.len == 0)
        {
            ++st->at;
            st->step();
            return;
        }
        // By the file layer where it can (a clone on a file system that shares extents), the bytes never in the
        // process; through memory, as a READ and a WRITE, for the rest of the request once it cannot.
        if (st->in_kernel && from->handle)
        {
            // The chunks that follow on from this one in both files go as one copy: a client asks for 16 MiB as
            // sixteen chunks end to end, which is one clone, not sixteen.
            chunk run = c;
            size_t n = 1;
            for (size_t i = st->at + 1; i < st->chunks.size(); ++i, ++n)
            {
                const chunk& x = st->chunks[i];
                if (x.len == 0 || x.from != run.from + run.len || x.to != run.to + run.len)
                    break;
                run.len += x.len;
            }
            staged(dst_vid, [this, alive, st, dst_vid, c = run, n, fail, src = from->handle](uint32_t sst)
            {
                if (!*alive)
                    return;
                open* to = open_of(dst_vid);
                if (sst != status::success || !to)
                {
                    fail(*st, to ? sst : status::file_closed);
                    return;
                }
                copy_staged(*to, dst_vid, src, c.from, c.len, c.to, [st, c, n, fail](fs::fs_err e)
                {
                    if (e == fs::fs_err::not_supported)
                        st->in_kernel = false;
                    else if (e != fs::fs_err::ok)
                    {
                        fail(*st, e == fs::fs_err::too_large ? status::file_too_large : status::disk_full);
                        return;
                    }
                    else
                    {
                        st->total += c.len;
                        st->at += n;
                    }
                    if (st->step)
                        st->step();
                });
            });
            return;
        }
        st->buf->resize(c.len);
        if (!read_open(*from, c.from, c.len, st->buf->data(), [this, alive, st, dst_vid, c, fail](fs::fs_err e, uint32_t got)
            {
                if (!*alive)
                    return;
                if (e != fs::fs_err::ok || got != c.len)
                {
                    fail(*st, e != fs::fs_err::ok ? status_of(e) : status::invalid_view_size);
                    return;
                }
                staged(dst_vid, [this, alive, st, dst_vid, c, fail](uint32_t sst)
                {
                    if (!*alive)
                        return;
                    open* to = open_of(dst_vid);
                    if (sst != status::success || !to)
                    {
                        fail(*st, to ? sst : status::file_closed);
                        return;
                    }
                    write_staged(*to, dst_vid, c.to, std::string_view(*st->buf), st->buf, [st, c, fail](fs::fs_err we)
                    {
                        if (we != fs::fs_err::ok)
                        {
                            fail(*st, we == fs::fs_err::too_large ? status::file_too_large : status::disk_full);
                            return;
                        }
                        st->total += c.len;
                        ++st->at;
                        // The next chunk reads into a buffer of its own: the one just written may still be held.
                        st->buf = std::make_shared<std::string>();
                        if (st->step)
                            st->step();
                    });
                });
            }))
            fail(*st, status::file_closed);
    };
    st->step();
}

}   // namespace socketley::storage::smb
