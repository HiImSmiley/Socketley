#include "smb_codec.h"

#include <algorithm>
#include <cstring>

#include "../../../shared/util/unicode.h"

namespace socketley::storage::smb
{

namespace
{

constexpr std::string_view smb2_magic = std::string_view("\xFESMB", 4);
constexpr std::string_view smb1_magic = std::string_view("\xFFSMB", 4);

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

// A field written once what it says is known, at `at` of `out`.
void set32(std::string& out, size_t at, uint32_t v)
{
    for (int i = 0; i < 4; ++i)
        out[at + static_cast<size_t>(i)] = static_cast<char>((v >> (8 * i)) & 0xff);
}

void pad8(std::string& out, size_t base = 0)
{
    while ((base + out.size()) % 8)
        out += '\0';
}

// The body of a request behind its header, which must be at least `fixed` bytes long and say `size`.
bool body_of(std::string_view msg, uint16_t size, size_t fixed, std::string_view& body)
{
    if (msg.size() < header_size + fixed || le16(msg, header_size) != size)
        return false;
    body = msg.substr(header_size);
    return true;
}

// The bytes `len` long at `off` from the header's start; nothing for a length of 0, wherever it points.
bool span(std::string_view msg, uint64_t off, uint64_t len, std::string_view& out)
{
    out = {};
    if (len == 0)
        return true;
    if (off < header_size || off > msg.size() || len > msg.size() - off)
        return false;
    out = msg.substr(static_cast<size_t>(off), static_cast<size_t>(len));
    return true;
}

bool name_at(std::string_view msg, uint64_t off, uint64_t len, std::string& out)
{
    std::string_view raw;
    return span(msg, off, len, raw) && unicode::from_utf16le(raw, out);
}

file_id id_at(std::string_view b, size_t at)
{
    return file_id{le64(b, at), le64(b, at + 8)};
}

void put_id(std::string& out, const file_id& id)
{
    put64(out, id.persistent);
    put64(out, id.volatile_id);
}

void put_basics(std::string& out, const file_basics& b, bool attributes = true)
{
    put64(out, b.creation);
    put64(out, b.last_access);
    put64(out, b.last_write);
    put64(out, b.change);
    put64(out, b.allocation);
    put64(out, b.end_of_file);
    if (attributes)
        put32(out, b.attributes);
}

std::vector<uint16_t> u16_list(std::string_view s, size_t at, size_t n)
{
    std::vector<uint16_t> out;
    out.reserve(n);
    for (size_t i = 0; i < n; ++i)
        out.push_back(le16(s, at + 2 * i));
    return out;
}

}   // namespace

bool parse_header(std::string_view msg, header& h)
{
    if (msg.size() < header_size || msg.substr(0, 4) != smb2_magic || le16(msg, 4) != 64)
        return false;
    h.credit_charge = le16(msg, 6);
    h.status        = le32(msg, 8);
    h.command       = le16(msg, 12);
    h.credits       = le16(msg, 14);
    h.flags         = le32(msg, 16);
    h.next          = le32(msg, 20);
    h.message_id    = le64(msg, 24);
    if (h.flags & flag_async)
    {
        h.async_id   = le64(msg, 32);
        h.process_id = h.tree_id = 0;
    }
    else
    {
        h.process_id = le32(msg, 32);
        h.tree_id    = le32(msg, 36);
        h.async_id   = 0;
    }
    h.session_id = le64(msg, 40);
    std::memcpy(h.signature.data(), msg.data() + 48, 16);
    return true;
}

void write_header_at(char* p, const header& h)
{
    const auto le = [&p](uint64_t v, int n)
    {
        for (int i = 0; i < n; ++i)
            *p++ = static_cast<char>(v >> (8 * i));
    };
    std::memcpy(p, smb2_magic.data(), smb2_magic.size());
    p += smb2_magic.size();
    le(64, 2);
    le(h.credit_charge, 2);
    le(h.status, 4);
    le(h.command, 2);
    le(h.credits, 2);
    le(h.flags, 4);
    le(h.next, 4);
    le(h.message_id, 8);
    if (h.flags & flag_async)
        le(h.async_id, 8);
    else
    {
        le(h.process_id, 4);
        le(h.tree_id, 4);
    }
    le(h.session_id, 8);
    std::memcpy(p, h.signature.data(), 16);
}

void write_header(std::string& out, const header& h)
{
    const size_t at = out.size();
    out.resize(at + header_size);
    write_header_at(out.data() + at, h);
}

frame_status frame_length(std::string_view in, size_t max, size_t& len)
{
    if (in.size() < 4)
        return frame_status::need_more;
    if (in[0] != '\0')
        return frame_status::bad;
    len = static_cast<size_t>(static_cast<uint8_t>(in[1])) << 16 | static_cast<size_t>(static_cast<uint8_t>(in[2])) << 8 |
          static_cast<uint8_t>(in[3]);
    if (len > max || len < 4)
        return frame_status::bad;
    return frame_status::ok;
}

void write_frame_length(std::string& out, size_t len)
{
    out += '\0';
    out += static_cast<char>((len >> 16) & 0xff);
    out += static_cast<char>((len >> 8) & 0xff);
    out += static_cast<char>(len & 0xff);
}

bool split_compound(std::string_view frame, std::vector<std::string_view>& out)
{
    out.clear();
    while (!frame.empty())
    {
        if (frame.size() < header_size || frame.substr(0, 4) != smb2_magic)
            return false;
        const uint32_t next = le32(frame, 20);
        if (next == 0)
        {
            out.push_back(frame);
            return true;
        }
        if (next < header_size || next % 8 || next >= frame.size())
            return false;
        out.push_back(frame.substr(0, next));
        frame.remove_prefix(next);
    }
    return true;
}

uint64_t charged_payload(std::string_view msg)
{
    if (msg.size() < header_size + 8)
        return 0;
    const std::string_view b = msg.substr(header_size);
    const auto at = [&b](size_t off) -> uint64_t { return off + 4 <= b.size() ? le32(b, off) : 0; };
    switch (static_cast<cmd>(le16(msg, 12)))
    {
        // Length, what READ asks for and WRITE carries, behind StructureSize and two bytes.
        case cmd::read:
        case cmd::write:           return at(4);
        // InputCount, MaxInputResponse and MaxOutputResponse.
        case cmd::ioctl:           return std::max({at(28), at(32), at(44)});
        case cmd::query_directory: return at(28);
        case cmd::change_notify:   return at(4);
        // OutputBufferLength and InputBufferLength.
        case cmd::query_info:      return std::max(at(4), at(12));
        case cmd::set_info:        return at(4);
        default:                   return 0;
    }
}

smb1_offer smb1_negotiate(std::string_view msg)
{
    // A 32-byte header with command 0x72, a word count of 0, a byte count, and the dialects, each 0x02 and a name.
    if (msg.size() < 35 || msg.substr(0, 4) != smb1_magic || static_cast<uint8_t>(msg[4]) != 0x72 || msg[32] != 0)
        return smb1_offer::none;
    const size_t count = le16(msg, 33);
    std::string_view d = msg.substr(35, std::min<size_t>(count, msg.size() - 35));
    smb1_offer best = smb1_offer::none;
    while (d.size() >= 2 && d[0] == 0x02)
    {
        const size_t end = d.find('\0', 1);
        if (end == std::string_view::npos)
            break;
        const std::string_view name = d.substr(1, end - 1);
        if (name == "SMB 2.???")
            best = smb1_offer::smb2_any;
        else if (name == "SMB 2.002" && best == smb1_offer::none)
            best = smb1_offer::smb2_002;
        d.remove_prefix(end + 1);
    }
    return best;
}

bool parse_negotiate(std::string_view msg, negotiate_req& out)
{
    std::string_view b;
    if (!body_of(msg, 36, 36, b))
        return false;
    const uint16_t count = le16(b, 2);
    if (count == 0 || b.size() < 36 + 2u * count)
        return false;
    out = negotiate_req{};
    out.security_mode = le16(b, 4);
    out.capabilities  = le32(b, 8);
    std::memcpy(out.client_guid.data(), b.data() + 12, 16);
    out.dialects = u16_list(b, 36, count);
    bool offers_311 = false;
    for (const uint16_t d : out.dialects)
        offers_311 = offers_311 || d == dialect_311;
    if (!offers_311)
        return true;
    // 3.1.1's contexts, each 8-byte aligned from the header's start.
    uint64_t off = le32(b, 28);
    const uint16_t n = le16(b, 32);
    for (uint16_t i = 0; i < n; ++i)
    {
        off = (off + 7) & ~uint64_t{7};
        std::string_view head;
        if (!span(msg, off, 8, head))
            return false;
        const uint16_t type = le16(head, 0), len = le16(head, 2);
        std::string_view data;
        if (!span(msg, off + 8, len, data))
            return false;
        switch (type)
        {
            case ctx_preauth:
            {
                if (len < 4)
                    return false;
                const uint16_t hc = le16(data, 0), sl = le16(data, 2);
                if (hc == 0 || data.size() < 4 + 2u * hc + sl)
                    return false;
                out.has_preauth = true;
                out.hashes = u16_list(data, 4, hc);
                out.salt.assign(data.substr(4 + 2u * hc, sl));
                break;
            }
            case ctx_encryption:
            {
                if (len < 2)
                    return false;
                const uint16_t cc = le16(data, 0);
                if (data.size() < 2 + 2u * cc)
                    return false;
                out.ciphers = u16_list(data, 2, cc);
                break;
            }
            case ctx_signing:
            {
                if (len < 2)
                    return false;
                const uint16_t sc = le16(data, 0);
                if (data.size() < 2 + 2u * sc)
                    return false;
                out.signing = u16_list(data, 2, sc);
                break;
            }
            case ctx_compression:
            {
                if (len < 8)
                    return false;
                const uint16_t cc = le16(data, 0);
                if (data.size() < 8 + 2u * cc)
                    return false;
                out.compression_flags = le32(data, 4);
                out.compression = u16_list(data, 8, cc);
                break;
            }
            case ctx_netname:
                if (!unicode::from_utf16le(data, out.netname))
                    out.netname.clear();
                break;
            case ctx_posix:
                out.posix = data == posix_guid;
                break;
            default:
                break;
        }
        off += 8 + len;
    }
    return out.has_preauth;
}

bool parse_dfs_referral_req(std::string_view in, uint16_t& max_level, std::string& path)
{
    if (in.size() < 4)
        return false;
    max_level = le16(in, 0);
    std::string_view name = in.substr(2);
    // UTF-16LE up to its NUL.
    size_t n = 0;
    while (n + 1 < name.size() && (name[n] != '\0' || name[n + 1] != '\0'))
        n += 2;
    return n + 1 < name.size() && unicode::from_utf16le(name.substr(0, n), path) && !path.empty();
}

std::string build_dfs_referral(std::string_view consumed, const std::vector<std::string>& targets, uint32_t ttl_secs)
{
    std::string dfs_path, out;
    unicode::to_utf16le(consumed, dfs_path);
    dfs_path.append(2, '\0');
    // PathConsumed counts the bytes of the path without its NUL; the referrals are root targets of storage servers.
    put16(out, static_cast<uint16_t>(dfs_path.size() - 2));
    put16(out, static_cast<uint16_t>(targets.size()));
    put32(out, 0x3);   // ReferralServers | StorageServers
    constexpr size_t entry = 34;
    const size_t entries = entry * targets.size();
    std::vector<std::string> names;
    for (const std::string& t : targets)
    {
        std::string u;
        unicode::to_utf16le(t, u);
        u.append(2, '\0');
        names.push_back(std::move(u));
    }
    // Each entry's offsets count from that entry: the DFS path and its alternate (the same) once after all entries,
    // then each target's name.
    const size_t strings_at = entries;
    size_t name_at = strings_at + dfs_path.size();
    for (size_t i = 0; i < targets.size(); ++i)
    {
        const size_t here = entry * i;
        put16(out, 3);
        put16(out, static_cast<uint16_t>(entry));
        put16(out, 1);   // ServerType: a root target
        put16(out, 0);
        put32(out, ttl_secs);
        put16(out, static_cast<uint16_t>(strings_at - here));
        put16(out, static_cast<uint16_t>(strings_at - here));
        put16(out, static_cast<uint16_t>(name_at - here));
        out.append(16, '\0');
        name_at += names[i].size();
    }
    out += dfs_path;
    for (const std::string& n : names)
        out += n;
    return out;
}

std::string build_negotiate(const negotiate_resp& r)
{
    const bool v311 = r.dialect == dialect_311;
    std::string ctx;
    uint16_t nctx = 0;
    const auto context = [&ctx, &nctx](uint16_t type, const std::string& data)
    {
        pad8(ctx);
        put16(ctx, type);
        put16(ctx, static_cast<uint16_t>(data.size()));
        put32(ctx, 0);
        ctx += data;
        ++nctx;
    };
    if (v311)
    {
        std::string pre;
        put16(pre, 1);
        put16(pre, static_cast<uint16_t>(r.salt.size()));
        put16(pre, hash_sha512);
        pre += r.salt;
        context(ctx_preauth, pre);
        if (r.cipher)
        {
            std::string enc;
            put16(enc, 1);
            put16(enc, r.cipher);
            context(ctx_encryption, enc);
        }
        if (r.has_signing)
        {
            std::string sig;
            put16(sig, 1);
            put16(sig, r.signing);
            context(ctx_signing, sig);
        }
        if (r.posix)
            context(ctx_posix, std::string(posix_guid));
        if (!r.compression.empty())
        {
            std::string comp;
            put16(comp, static_cast<uint16_t>(r.compression.size()));
            put16(comp, 0);
            put32(comp, r.compression_flags);
            for (const uint16_t a : r.compression)
                put16(comp, a);
            context(ctx_compression, comp);
        }
    }
    std::string out;
    put16(out, 65);
    put16(out, r.security_mode);
    put16(out, r.dialect);
    put16(out, v311 ? nctx : 0);
    out.append(reinterpret_cast<const char*>(r.server_guid.data()), 16);
    put32(out, r.capabilities);
    put32(out, r.max_transact);
    put32(out, r.max_read);
    put32(out, r.max_write);
    put64(out, r.system_time);
    put64(out, 0);
    put16(out, static_cast<uint16_t>(header_size + 64));
    put16(out, static_cast<uint16_t>(r.security_blob.size()));
    const size_t ctx_at_field = out.size();
    put32(out, 0);
    out += r.security_blob;
    if (v311)
    {
        pad8(out, header_size);
        set32(out, ctx_at_field, static_cast<uint32_t>(header_size + out.size()));
        out += ctx;
    }
    else if (r.security_blob.empty())
        out += '\0';
    return out;
}

bool parse_session_setup(std::string_view msg, session_setup_req& out)
{
    std::string_view b;
    if (!body_of(msg, 25, 24, b))
        return false;
    out.flags            = static_cast<uint8_t>(b[2]);
    out.security_mode    = static_cast<uint8_t>(b[3]);
    out.capabilities     = le32(b, 4);
    out.previous_session = le64(b, 16);
    return span(msg, le16(b, 12), le16(b, 14), out.blob);
}

std::string build_session_setup(uint16_t session_flags, std::string_view blob)
{
    std::string out;
    put16(out, 9);
    put16(out, session_flags);
    put16(out, static_cast<uint16_t>(header_size + 8));
    put16(out, static_cast<uint16_t>(blob.size()));
    out += blob;
    if (blob.empty())
        out += '\0';
    return out;
}

bool parse_tree_connect(std::string_view msg, tree_connect_req& out)
{
    std::string_view b;
    if (!body_of(msg, 9, 8, b))
        return false;
    return name_at(msg, le16(b, 4), le16(b, 6), out.path) && !out.path.empty();
}

std::string build_tree_connect(uint8_t share_type, uint32_t share_flags, uint32_t capabilities, uint32_t max_access)
{
    std::string out;
    put16(out, 16);
    out += static_cast<char>(share_type);
    out += '\0';
    put32(out, share_flags);
    put32(out, capabilities);
    put32(out, max_access);
    return out;
}

std::string build_empty()
{
    std::string out;
    put16(out, 4);
    put16(out, 0);
    return out;
}

bool parse_empty(std::string_view msg)
{
    std::string_view b;
    return body_of(msg, 4, 4, b);
}

bool parse_create(std::string_view msg, create_req& out)
{
    std::string_view b;
    if (!body_of(msg, 57, 56, b))
        return false;
    out = create_req{};
    out.oplock         = static_cast<uint8_t>(b[3]);
    out.impersonation  = le32(b, 4);
    out.desired_access = le32(b, 24);
    out.attributes     = le32(b, 28);
    out.share_access   = le32(b, 32);
    out.disposition    = le32(b, 36);
    out.options        = le32(b, 40);
    // A name of odd length is no UTF-16, and one of none is the share's root.
    const uint16_t name_len = le16(b, 46);
    if (out.options & opt_open_by_file_id)
    {
        // Eight bytes of file id where the name would be, and nothing else. Any other length leaves file_id 0, which
        // the CREATE answers NOT_SUPPORTED as Windows does (smbtorture smb2.create.gentest).
        std::string_view id;
        if (name_len == 8)
        {
            if (!span(msg, le16(b, 44), 8, id))
                return false;
            out.file_id = le64(id, 0);
            if (!out.file_id)
                return false;
        }
    }
    else if (name_len % 2 || !name_at(msg, le16(b, 44), name_len, out.name))
        return false;
    std::string_view ctx;
    if (!span(msg, le32(b, 48), le32(b, 52), ctx))
        return false;
    while (!ctx.empty())
    {
        if (ctx.size() < 16)
            return false;
        const uint32_t next = le32(ctx, 0);
        const uint16_t name_off = le16(ctx, 4), nlen = le16(ctx, 6), data_off = le16(ctx, 10);
        const uint32_t dlen = le32(ctx, 12);
        const size_t whole = next ? next : ctx.size();
        // A name is four bytes at least (MS-SMB2 2.2.13.2; Windows answers a shorter one INVALID_PARAMETER).
        if (whole > ctx.size() || (next && (next % 8 || next < 16)) || name_off > whole || nlen < 4 || nlen > whole - name_off ||
            (dlen && (data_off > whole || dlen > whole - data_off)))
            return false;
        create_context c;
        c.name.assign(ctx.substr(name_off, nlen));
        if (dlen)
            c.data = ctx.substr(data_off, dlen);
        out.contexts.push_back(std::move(c));
        if (out.contexts.size() > 64)
            return false;
        if (!next)
            break;
        ctx.remove_prefix(next);
    }
    return true;
}

std::string build_create(const create_resp& r)
{
    std::string ctx;
    for (size_t i = 0; i < r.contexts.size(); ++i)
    {
        const auto& [name, data] = r.contexts[i];
        std::string one;
        put32(one, 0);
        put16(one, 16);
        put16(one, static_cast<uint16_t>(name.size()));
        put16(one, 0);
        const size_t data_off = 16 + ((name.size() + 7) & ~size_t{7});
        put16(one, static_cast<uint16_t>(data.empty() ? 0 : data_off));
        put32(one, static_cast<uint32_t>(data.size()));
        one += name;
        pad8(one);
        one += data;
        if (i + 1 < r.contexts.size())
        {
            pad8(one);
            set32(one, 0, static_cast<uint32_t>(one.size()));
        }
        ctx += one;
    }
    std::string out;
    out.reserve(88 + ctx.size() + 1);
    put16(out, 89);
    out += static_cast<char>(r.oplock);
    out += '\0';
    put32(out, r.action);
    put_basics(out, r.basics);
    put32(out, 0);
    put_id(out, r.id);
    put32(out, ctx.empty() ? 0 : static_cast<uint32_t>(header_size + 88));
    put32(out, static_cast<uint32_t>(ctx.size()));
    out += ctx;
    if (ctx.empty())
        out += '\0';
    return out;
}

bool parse_close(std::string_view msg, close_req& out)
{
    std::string_view b;
    if (!body_of(msg, 24, 24, b))
        return false;
    out.flags = le16(b, 2);
    out.id    = id_at(b, 8);
    return true;
}

std::string build_close(uint16_t flags, const file_basics& b)
{
    std::string out;
    out.reserve(60);
    put16(out, 60);
    put16(out, flags);
    put32(out, 0);
    if (flags & close_postquery)
        put_basics(out, b);
    else
        out.append(52, '\0');
    return out;
}

bool parse_flush(std::string_view msg, file_id& id)
{
    std::string_view b;
    if (!body_of(msg, 24, 24, b))
        return false;
    id = id_at(b, 8);
    return true;
}

bool parse_read(std::string_view msg, read_req& out)
{
    std::string_view b;
    if (!body_of(msg, 49, 48, b))
        return false;
    out.flags   = static_cast<uint8_t>(b[3]);
    out.length  = le32(b, 4);
    out.offset  = le64(b, 8);
    out.id      = id_at(b, 16);
    out.minimum = le32(b, 32);
    return true;
}

std::string build_read_head(uint32_t data_length)
{
    std::string out;
    put16(out, 17);
    out += static_cast<char>(read_data_offset);
    out += '\0';
    put32(out, data_length);
    put32(out, 0);
    put32(out, 0);
    return out;
}

bool parse_write(std::string_view msg, write_req& out)
{
    std::string_view b;
    if (!body_of(msg, 49, 48, b))
        return false;
    out.offset = le64(b, 8);
    out.id     = id_at(b, 16);
    out.flags  = le32(b, 44);
    return span(msg, le16(b, 2), le32(b, 4), out.data);
}

std::string build_write(uint32_t count)
{
    std::string out;
    put16(out, 17);
    put16(out, 0);
    put32(out, count);
    put32(out, 0);
    put16(out, 0);
    put16(out, 0);
    return out;
}

bool parse_query_directory(std::string_view msg, query_directory_req& out)
{
    std::string_view b;
    if (!body_of(msg, 33, 32, b))
        return false;
    out.info_class    = static_cast<uint8_t>(b[2]);
    out.flags         = static_cast<uint8_t>(b[3]);
    out.file_index    = le32(b, 4);
    out.id            = id_at(b, 8);
    out.output_length = le32(b, 28);
    const uint16_t len = le16(b, 26);
    if (len % 2 || !name_at(msg, le16(b, 24), len, out.pattern))
        return false;
    if (out.pattern.empty())
        out.pattern = "*";
    return true;
}

bool parse_query_info(std::string_view msg, query_info_req& out)
{
    std::string_view b;
    if (!body_of(msg, 41, 40, b))
        return false;
    out.type          = static_cast<uint8_t>(b[2]);
    out.info_class    = static_cast<uint8_t>(b[3]);
    out.output_length = le32(b, 4);
    out.additional    = le32(b, 16);
    out.flags         = le32(b, 20);
    out.id            = id_at(b, 24);
    return span(msg, le16(b, 8), le32(b, 12), out.input);
}

std::string build_buffer_resp(std::string_view buffer)
{
    std::string out;
    put16(out, 9);
    put16(out, static_cast<uint16_t>(buffer.empty() ? 0 : header_size + 8));
    put32(out, static_cast<uint32_t>(buffer.size()));
    out += buffer;
    if (buffer.empty())
        out += '\0';
    return out;
}

bool parse_set_info(std::string_view msg, set_info_req& out)
{
    std::string_view b;
    if (!body_of(msg, 33, 32, b))
        return false;
    out.type       = static_cast<uint8_t>(b[2]);
    out.info_class = static_cast<uint8_t>(b[3]);
    out.additional = le32(b, 12);
    out.id         = id_at(b, 16);
    return span(msg, le16(b, 8), le32(b, 4), out.buffer);
}

std::string build_set_info()
{
    std::string out;
    put16(out, 2);
    return out;
}

bool parse_ioctl(std::string_view msg, ioctl_req& out)
{
    std::string_view b;
    if (!body_of(msg, 57, 56, b))
        return false;
    out.ctl_code   = le32(b, 4);
    out.id         = id_at(b, 8);
    out.max_output = le32(b, 44);
    out.flags      = le32(b, 48);
    return span(msg, le32(b, 24), le32(b, 28), out.input);
}

std::string build_ioctl(uint32_t ctl_code, const file_id& id, std::string_view output)
{
    std::string out;
    const uint32_t at = static_cast<uint32_t>(header_size + 48);
    put16(out, 49);
    put16(out, 0);
    put32(out, ctl_code);
    put_id(out, id);
    put32(out, at);
    put32(out, 0);
    put32(out, at);
    put32(out, static_cast<uint32_t>(output.size()));
    put32(out, 0);
    put32(out, 0);
    out += output;
    return out;
}

bool parse_lock(std::string_view msg, lock_req& out)
{
    std::string_view b;
    if (!body_of(msg, 48, 48, b))
        return false;
    const uint16_t count = le16(b, 2);
    if (count == 0 || b.size() < 24 + 24u * count)
        return false;
    out.sequence = le32(b, 4);
    out.id       = id_at(b, 8);
    out.locks.clear();
    for (uint16_t i = 0; i < count; ++i)
    {
        const size_t at = 24 + 24u * i;
        out.locks.push_back({le64(b, at), le64(b, at + 8), le32(b, at + 16)});
    }
    return true;
}

bool parse_change_notify(std::string_view msg, change_notify_req& out)
{
    std::string_view b;
    if (!body_of(msg, 32, 32, b))
        return false;
    out.flags         = le16(b, 2);
    out.output_length = le32(b, 4);
    out.id            = id_at(b, 8);
    out.filter        = le32(b, 24);
    return true;
}

std::string build_notify_info(const std::vector<std::pair<uint32_t, std::string>>& changes)
{
    std::string out;
    size_t last = 0;
    for (const auto& [action, name] : changes)
    {
        std::string windows(name);
        std::replace(windows.begin(), windows.end(), '/', '\\');
        std::string u16;
        if (!socketley::unicode::to_utf16le(windows, u16))
            continue;
        if (!out.empty())
        {
            while (out.size() % 4)
                out += '\0';
            const uint32_t next = static_cast<uint32_t>(out.size() - last);
            for (int k = 0; k < 4; ++k)
                out[last + static_cast<size_t>(k)] = static_cast<char>((next >> (8 * k)) & 0xff);
        }
        last = out.size();
        put32(out, 0);
        put32(out, action);
        put32(out, static_cast<uint32_t>(u16.size()));
        out += u16;
    }
    return out;
}

size_t notify_info_size(size_t had, std::string_view name)
{
    std::string u16;
    if (!socketley::unicode::to_utf16le(name, u16))
        return had;
    return (had + 3) / 4 * 4 + 12 + u16.size();
}

bool parse_lease_ctx(std::string_view d, lease_ctx& out)
{
    if (d.size() != 32 && d.size() != 52)
        return false;
    out = lease_ctx{};
    std::memcpy(out.key.data(), d.data(), 16);
    out.state = le32(d, 16);
    out.flags = le32(d, 20);
    if (d.size() == 52)
    {
        out.v2 = true;
        std::memcpy(out.parent.data(), d.data() + 32, 16);
        out.epoch = le16(d, 48);
    }
    return true;
}

std::string build_lease_ctx(const lease_ctx& l)
{
    std::string out(reinterpret_cast<const char*>(l.key.data()), 16);
    put32(out, l.state);
    put32(out, l.flags);
    put64(out, 0);
    if (l.v2)
    {
        out.append(reinterpret_cast<const char*>(l.parent.data()), 16);
        put16(out, l.epoch);
        put16(out, 0);
    }
    return out;
}

std::string build_oplock_break(uint8_t level, const file_id& id)
{
    std::string out;
    put16(out, 24);
    out += static_cast<char>(level);
    out += '\0';
    put32(out, 0);
    put_id(out, id);
    return out;
}

std::string build_lease_break(const std::array<uint8_t, 16>& key, uint16_t epoch, uint32_t flags, uint32_t from,
                              uint32_t to)
{
    std::string out;
    put16(out, 44);
    put16(out, epoch);
    put32(out, flags);
    out.append(reinterpret_cast<const char*>(key.data()), 16);
    put32(out, from);
    put32(out, to);
    // BreakReason, AccessMaskHint, ShareMaskHint.
    out.append(12, '\0');
    return out;
}

bool parse_break_ack(std::string_view msg, break_ack& out)
{
    if (msg.size() < header_size + 24)
        return false;
    out = break_ack{};
    const uint16_t size = le16(msg, header_size);
    std::string_view b;
    if (size == 24)
    {
        if (!body_of(msg, 24, 24, b))
            return false;
        out.level = static_cast<uint8_t>(b[2]);
        out.id = id_at(b, 8);
        return true;
    }
    if (size != 36 || !body_of(msg, 36, 36, b))
        return false;
    out.lease = true;
    std::memcpy(out.key.data(), b.data() + 8, 16);
    out.state = le32(b, 24);
    return true;
}

std::string build_break_ack(const break_ack& a)
{
    std::string out;
    if (!a.lease)
    {
        put16(out, 24);
        out += static_cast<char>(a.level);
        out += '\0';
        put32(out, 0);
        put_id(out, a.id);
        return out;
    }
    put16(out, 36);
    put16(out, 0);
    put32(out, 0);
    out.append(reinterpret_cast<const char*>(a.key.data()), 16);
    put32(out, a.state);
    put64(out, 0);
    return out;
}

std::string build_error()
{
    std::string out;
    put16(out, 9);
    out += '\0';
    out += '\0';
    put32(out, 0);
    out += '\0';
    return out;
}

}   // namespace socketley::storage::smb
