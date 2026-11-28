#include "smb_info.h"

#include <algorithm>
#include <tuple>

#include "../../../shared/util/unicode.h"

namespace socketley::storage::smb
{

namespace
{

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

void set32(std::string& out, size_t at, uint32_t v)
{
    for (int i = 0; i < 4; ++i)
        out[at + static_cast<size_t>(i)] = static_cast<char>((v >> (8 * i)) & 0xff);
}

void put_times(std::string& out, const file_basics& b)
{
    put64(out, b.creation);
    put64(out, b.last_access);
    put64(out, b.last_write);
    put64(out, b.change);
}

std::string wide(std::string_view utf8)
{
    std::string w;
    if (!unicode::to_utf16le(utf8, w))
        w.clear();
    return w;
}

uint32_t attributes_of(const info_entry& e)
{
    const uint32_t a = e.basics.attributes ? e.basics.attributes : e.directory ? attr_directory : attr_archive;
    return e.directory ? (a | attr_directory) : a;
}

}   // namespace

bool listing_class(uint8_t c)
{
    return c == fi_directory || c == fi_full_directory || c == fi_both_directory || c == fi_names ||
           c == fi_id_both_directory || c == fi_id_full_directory || c == fi_posix;
}

std::string posix_tail(const info_entry& e)
{
    std::string out;
    put32(out, e.directory ? 2 : 1);
    put32(out, e.reparse_tag);
    put32(out, e.posix_mode);
    out += sid_bytes(sid{22, {1, e.uid}});
    out += sid_bytes(sid{22, {2, e.gid}});
    return out;
}

namespace
{

// SMB2_FILE_POSIX_INFO's fixed part: the four times, EndOfFile then AllocationSize (in that order), the DOS
// attributes, the inode, a device and a zero, then posix_tail.
void put_posix(std::string& out, const info_entry& e, uint32_t attrs)
{
    put_times(out, e.basics);
    put64(out, e.directory ? 0 : e.basics.end_of_file);
    put64(out, e.directory ? 0 : e.basics.allocation);
    put32(out, attrs);
    put64(out, e.file_id);
    put32(out, 0);
    put32(out, 0);
    out += posix_tail(e);
}

}   // namespace

bool append_entry(std::string& out, size_t& last, uint8_t c, const info_entry& e, uint32_t max)
{
    if (!listing_class(c))
        return false;
    const std::string name = wide(e.name);
    std::string one;
    put32(one, 0);
    put32(one, 0);
    if (c == fi_posix)
    {
        put_posix(one, e, attributes_of(e));
        put32(one, static_cast<uint32_t>(name.size()));
        one += name;
    }
    else if (c == fi_names)
    {
        put32(one, static_cast<uint32_t>(name.size()));
        one += name;
    }
    else
    {
        put_times(one, e.basics);
        put64(one, e.directory ? 0 : e.basics.end_of_file);
        put64(one, e.directory ? 0 : e.basics.allocation);
        put32(one, attributes_of(e));
        put32(one, static_cast<uint32_t>(name.size()));
        const bool apple = e.aapl && c == fi_id_both_directory;
        if (c != fi_directory)
            put32(one, apple ? e.max_access : e.reparse_tag);
        if (apple)
        {
            one += '\0';
            one += '\0';
            put64(one, e.rsrc_len);
            std::string f = e.finder16;
            f.resize(16, '\0');
            one += f;
        }
        else if (c == fi_both_directory || c == fi_id_both_directory)
        {
            // No 8.3 name, as a server with them off answers.
            one += '\0';
            one += '\0';
            one.append(24, '\0');
        }
        if (c == fi_id_both_directory)
        {
            put16(one, 0);
            put64(one, e.file_id);
        }
        else if (c == fi_id_full_directory)
        {
            put32(one, 0);
            put64(one, e.file_id);
        }
        one += name;
    }
    const size_t at = out.empty() ? 0 : (out.size() + 7) & ~size_t{7};
    if (at + one.size() > max)
        return false;
    if (!out.empty())
    {
        out.resize(at, '\0');
        set32(out, last, static_cast<uint32_t>(at - last));
    }
    last = at;
    out += one;
    return true;
}

std::string file_info(uint8_t c, const info_entry& e, std::string_view path)
{
    std::string out;
    const auto basic = [&out, &e]()
    {
        put_times(out, e.basics);
        put32(out, attributes_of(e));
        put32(out, 0);
    };
    const auto standard = [&out, &e]()
    {
        put64(out, e.directory ? 0 : e.basics.allocation);
        put64(out, e.directory ? 0 : e.basics.end_of_file);
        // A file set to be removed has no link left (MS-FSCC 2.4.41 as Windows fills it; smbtorture smb2.setinfo).
        put32(out, e.delete_pending ? 0 : 1);
        out += static_cast<char>(e.delete_pending ? 1 : 0);
        out += static_cast<char>(e.directory ? 1 : 0);
        put16(out, 0);
    };
    const auto name = [&out, path]()
    {
        const std::string w = wide(path);
        put32(out, static_cast<uint32_t>(w.size()));
        out += w;
    };
    switch (c)
    {
        case fi_basic:       basic(); break;
        case fi_standard:    standard(); break;
        case fi_internal:    put64(out, e.file_id); break;
        case fi_ea:          put32(out, 0); break;
        case fi_access:      put32(out, e.access); break;
        case fi_position:    put64(out, e.position); break;
        case fi_mode:        put32(out, 0); break;
        case fi_alignment:   put32(out, 0); break;
        case fi_name:        name(); break;
        // The name as the share has it, which is the name it was opened by (MS-FSCC 2.4.30): no 8.3 names to expand.
        case fi_normalized_name: name(); break;
        case fi_all:
            basic();
            standard();
            put64(out, e.file_id);
            put32(out, 0);
            put32(out, e.access);
            put64(out, e.position);
            put32(out, 0);
            put32(out, 0);
            name();
            break;
        case fi_network_open:
            put_times(out, e.basics);
            put64(out, e.directory ? 0 : e.basics.allocation);
            put64(out, e.directory ? 0 : e.basics.end_of_file);
            put32(out, attributes_of(e));
            put32(out, 0);
            break;
        case fi_attribute_tag:
            put32(out, attributes_of(e));
            put32(out, e.reparse_tag);
            break;
        case fi_posix:
            put_posix(out, e, attributes_of(e));
            break;
        case fi_stream:
            // A file's one data stream; a folder has none.
            if (!e.directory)
            {
                const std::string s = wide("::$DATA");
                put32(out, 0);
                put32(out, static_cast<uint32_t>(s.size()));
                put64(out, e.basics.end_of_file);
                put64(out, e.basics.allocation);
                out += s;
            }
            break;
        default:
            return {};
    }
    return out;
}

std::string fs_info(uint8_t c, const volume& v)
{
    std::string out;
    switch (c)
    {
        case fs_volume:
        {
            const std::string label = wide(v.label);
            put64(out, v.created);
            put32(out, v.serial);
            put32(out, static_cast<uint32_t>(label.size()));
            out += '\0';
            out += '\0';
            out += label;
            break;
        }
        case fs_size:
            put64(out, v.total_units);
            put64(out, v.free_units);
            put32(out, 8);
            put32(out, 512);
            break;
        case fs_device:
            // FILE_DEVICE_DISK, mounted.
            put32(out, 7);
            put32(out, 0x20);
            break;
        case fs_attribute:
        {
            // Case preserved, Unicode on disk, ACLs (computed, shown on the Security tab), quotas (the share's space,
            // shown on the Quota tab), sparse files, reparse points (symbolic links), object IDs, extended attributes:
            // an NTFS that a client treats as one. Linux's cifs makes no symbolic link without the reparse points.
            const std::string name = wide("NTFS");
            put32(out, 0x2 | 0x4 | 0x8 | 0x20 | 0x40 | 0x80 | 0x10000 | 0x800000);
            put32(out, 255);
            put32(out, static_cast<uint32_t>(name.size()));
            out += name;
            break;
        }
        case fs_full_size:
            put64(out, v.total_units);
            put64(out, v.caller_free_units);
            put64(out, v.free_units);
            put32(out, 8);
            put32(out, 512);
            break;
        // FileFsControlInformation (MS-FSCC 2.5.2): no content-indexing filters and no default quota -- the space a
        // share shows is its own (Quota tab), not a per-user one this asks for.
        case fs_control:
            put64(out, 0);
            put64(out, 0);
            put64(out, 0);
            put64(out, ~uint64_t{0});
            put64(out, ~uint64_t{0});
            put32(out, 0);
            put32(out, 0);
            break;
        case fs_object_id:
            out.append(64, '\0');
            break;
        // FileFsPosixInformation, what Linux's cifs asks for statfs(2) on a mount with -o posix (smb311_posix_qfs_info):
        // the optimal transfer and the block of 4 KiB, the blocks as FileFsFullSizeInformation counts them (8 sectors
        // of 512 a unit), the file nodes unknown (0), and the volume's serial as the file system's id. Without it df
        // on such a mount was EIO (STATUS_INVALID_INFO_CLASS), and xfstests could not take the mount.
        case fs_posix:
            put32(out, 1u << 20);
            put32(out, 4096);
            put64(out, v.total_units);
            put64(out, v.free_units);
            put64(out, v.caller_free_units);
            put64(out, 0);
            put64(out, 0);
            put64(out, v.serial);
            break;
        case fs_sector_size:
            put32(out, 512);
            put32(out, 4096);
            put32(out, 4096);
            put32(out, 4096);
            // SSINFO_FLAGS_ALIGNED_DEVICE | SSINFO_FLAGS_PARTITION_ALIGNED_ON_DEVICE.
            put32(out, 0x3);
            put32(out, 0);
            put32(out, 0);
            break;
        default:
            return {};
    }
    return out;
}

// ─── Security descriptors ───────────────────────────────────────────────────

std::string sid_bytes(const sid& s)
{
    std::string out;
    out += '\x01';
    out += static_cast<char>(s.subs.size());
    for (int i = 5; i >= 0; --i)
        out += static_cast<char>((s.authority >> (8 * i)) & 0xff);
    for (const uint32_t v : s.subs)
        put32(out, v);
    return out;
}

std::string sid_text(const sid& s)
{
    std::string out = "S-1-" + std::to_string(s.authority);
    for (const uint32_t v : s.subs)
        out += "-" + std::to_string(v);
    return out;
}

namespace
{

std::string acl_bytes(const std::vector<ace>& aces)
{
    std::string body;
    for (const ace& a : aces)
    {
        const std::string who = sid_bytes(a.who);
        body += static_cast<char>(a.type);
        body += static_cast<char>(a.flags);
        put16(body, static_cast<uint16_t>(8 + who.size()));
        put32(body, a.mask);
        body += who;
    }
    std::string out;
    out += '\x02';
    out += '\0';
    put16(out, static_cast<uint16_t>(8 + body.size()));
    put16(out, static_cast<uint16_t>(aces.size()));
    put16(out, 0);
    return out + body;
}

uint16_t rd16(std::string_view s, size_t at)
{
    return static_cast<uint16_t>(static_cast<uint8_t>(s[at]) | static_cast<uint8_t>(s[at + 1]) << 8);
}

uint32_t rd32(std::string_view s, size_t at)
{
    return static_cast<uint32_t>(rd16(s, at)) | static_cast<uint32_t>(rd16(s, at + 2)) << 16;
}

// A SID at `at` of `in`, no further than `end`; its length in `len`.
bool read_sid(std::string_view in, size_t at, size_t end, sid& out, size_t& len)
{
    if (at > end || end > in.size() || end - at < 8 || in[at] != 1)
        return false;
    const size_t n = static_cast<uint8_t>(in[at + 1]);
    if (n > 15 || end - at < 8 + 4 * n)
        return false;
    out.authority = 0;
    for (size_t i = 0; i < 6; ++i)
        out.authority = out.authority << 8 | static_cast<uint8_t>(in[at + 2 + i]);
    out.subs.clear();
    for (size_t i = 0; i < n; ++i)
        out.subs.push_back(rd32(in, at + 8 + 4 * i));
    len = 8 + 4 * n;
    return true;
}

bool read_acl(std::string_view in, size_t at, std::vector<ace>& out)
{
    if (at > in.size() || in.size() - at < 8 || (in[at] != 2 && in[at] != 4))
        return false;
    const size_t size = rd16(in, at + 2), count = rd16(in, at + 4);
    if (size < 8 || size > in.size() - at)
        return false;
    const size_t end = at + size;
    size_t p = at + 8;
    out.clear();
    for (size_t i = 0; i < count; ++i)
    {
        if (end - p < 4)
            return false;
        ace a;
        a.type = static_cast<uint8_t>(in[p]);
        a.flags = static_cast<uint8_t>(in[p + 1]);
        const size_t len = rd16(in, p + 2);
        if (len < 4 || len > end - p)
            return false;
        if (a.type == ace_allowed || a.type == ace_denied)
        {
            size_t sl = 0;
            if (len < 16 || !read_sid(in, p + 8, p + len, a.who, sl))
                return false;
            a.mask = rd32(in, p + 4);
        }
        out.push_back(std::move(a));
        p += len;
    }
    return true;
}

}   // namespace

std::string build_security(const security_desc& d, uint32_t additional)
{
    std::string owner, group, dacl;
    if ((additional & sec_owner) && d.has_owner)
        owner = sid_bytes(d.owner);
    if ((additional & sec_group) && d.has_group)
        group = sid_bytes(d.group);
    if ((additional & sec_dacl) && d.has_dacl)
        dacl = acl_bytes(d.dacl);
    std::string out;
    out += '\x01';
    out += '\0';
    put16(out, static_cast<uint16_t>(d.control | se_self_relative | (dacl.empty() ? 0 : se_dacl_present)));
    uint32_t at = 20;
    const auto place = [&at](const std::string& part) -> uint32_t
    {
        if (part.empty())
            return 0;
        const uint32_t here = at;
        at += static_cast<uint32_t>(part.size());
        return here;
    };
    const uint32_t o_owner = place(owner), o_group = place(group), o_dacl = place(dacl);
    put32(out, o_owner);
    put32(out, o_group);
    put32(out, 0);
    put32(out, o_dacl);
    return out + owner + group + dacl;
}

bool parse_security(std::string_view in, security_desc& out)
{
    out = {};
    if (in.size() < 20 || in[0] != 1)
        return false;
    out.control = rd16(in, 2);
    if (!(out.control & se_self_relative))
        return false;
    const uint32_t o_owner = rd32(in, 4), o_group = rd32(in, 8), o_sacl = rd32(in, 12), o_dacl = rd32(in, 16);
    size_t len = 0;
    if (o_owner && !(out.has_owner = read_sid(in, o_owner, in.size(), out.owner, len)))
        return false;
    if (o_group && !(out.has_group = read_sid(in, o_group, in.size(), out.group, len)))
        return false;
    std::vector<ace> sacl;
    if (o_sacl && !(out.has_sacl = read_acl(in, o_sacl, sacl)))
        return false;
    if ((out.control & se_dacl_present) && o_dacl && !(out.has_dacl = read_acl(in, o_dacl, out.dacl)))
        return false;
    // DACL present with no list is a NULL DACL: everyone may do anything, which no computed descriptor says.
    if ((out.control & se_dacl_present) && !o_dacl)
        out.has_dacl = true;
    return true;
}

bool same_security(const security_desc& a, const security_desc& b, uint32_t additional)
{
    if ((additional & sec_owner) && (a.has_owner != b.has_owner || !(a.owner == b.owner)))
        return false;
    if ((additional & sec_group) && (a.has_group != b.has_group || !(a.group == b.group)))
        return false;
    if (additional & sec_dacl)
    {
        if (a.has_dacl != b.has_dacl || a.dacl.size() != b.dacl.size())
            return false;
        using key = std::tuple<uint8_t, uint32_t, uint64_t, std::vector<uint32_t>>;
        const auto keys = [](const std::vector<ace>& v)
        {
            std::vector<key> k;
            for (const ace& x : v)
                k.emplace_back(x.type, x.mask, x.who.authority, x.who.subs);
            std::sort(k.begin(), k.end());
            return k;
        };
        if (keys(a.dacl) != keys(b.dacl))
            return false;
    }
    return true;
}

}   // namespace socketley::storage::smb
